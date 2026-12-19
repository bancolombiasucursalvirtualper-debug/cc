const http = require("http");
const { spawn } = require("child_process");
const { randomUUID, timingSafeEqual } = require("crypto");
const fs = require("fs");
const path = require("path");
const os = require("os");

const ALLOWED = {
  winsport: "http://138.121.15.230:9002/WIN-SPORT/index.m3u8",
  local1:   "http://15.204.146.163:8002/play/a00h/index.m3u8",
  local2:   "http://181.78.12.119:16123/play/ch18/index.m3u8",
};

const CORS = {
  "access-control-allow-origin": "*",
  "cache-control": "no-store",
};

const PORT = process.env.PORT || 3000;
const TMPDIR = os.tmpdir();
const KEY = process.env.RELAY_KEY_RENDER || process.env.RELAY_KEY || "";
const PREVIOUS_KEY = process.env.RELAY_KEY || process.env.RELAY_KEY_PREVIOUS || "";
const UA = "VLC/3.0.20 LibVLC/3.0.20";

function safeEqual(candidate, expected) {
  if (typeof candidate !== "string" || !expected) return false;
  const a = Buffer.from(candidate);
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

// Protected endpoints require Authorization: Bearer; query-string credentials are rejected.
function hasRelayAuth(req) {
  const keys = [KEY, PREVIOUS_KEY].filter(Boolean);
  if (!keys.length) return false;
  const match = /^Bearer\s+(.+)$/i.exec(req.headers.authorization || "");
  return Boolean(match && keys.some((key) => safeEqual(match[1], key)));
}

function requireRelayAuth(req, res) {
  if (!KEY && !PREVIOUS_KEY) {
    res.writeHead(503, CORS);
    res.end("Relay sin RELAY_KEY configurada");
    return false;
  }
  if (!hasRelayAuth(req)) {
    res.writeHead(403, CORS);
    res.end("Prohibido");
    return false;
  }
  return true;
}

function safeInputHeader(value, maxLength = 500) {
  if (typeof value !== "string") return undefined;
  const clean = value.trim();
  if (!clean || clean.length > maxLength || /[\r\n\u0000-\u001f\u007f]/.test(clean)) return undefined;
  return clean;
}

function parseInputHeaders(value) {
  if (value === undefined || value === null) return {};
  if (typeof value !== "object" || Array.isArray(value)) {
    const error = new Error("Encabezados de origen inválidos");
    error.statusCode = 400;
    throw error;
  }

  const userAgent = safeInputHeader(value.userAgent);
  const referer = safeInputHeader(value.referer);
  if (value.userAgent !== undefined && !userAgent) {
    const error = new Error("User-Agent de origen inválido");
    error.statusCode = 400;
    throw error;
  }
  if (value.referer !== undefined && !referer) {
    const error = new Error("Referer de origen inválido");
    error.statusCode = 400;
    throw error;
  }
  if (referer) {
    let parsed;
    try { parsed = new URL(referer); } catch {}
    if (!parsed || !["http:", "https:"].includes(parsed.protocol)) {
      const error = new Error("Referer debe usar http o https");
      error.statusCode = 400;
      throw error;
    }
  }

  return { userAgent, referer };
}

function classifyFfmpegError(value) {
  const message = String(value || "").toLowerCase();
  if (/option .* not found|unrecognized option|error splitting the argument list/.test(message)) return "FFMPEG_OPTION_UNSUPPORTED";
  if (/http error 401|401 unauthorized|http error 403|403 forbidden/.test(message)) return "UPSTREAM_HTTP_403";
  if (/http error 404|404 not found/.test(message)) return "UPSTREAM_HTTP_404";
  if (/http error 429|429 too many/.test(message)) return "UPSTREAM_HTTP_429";
  if (/http error 4\d\d|server returned 4\d\d/.test(message)) return "UPSTREAM_HTTP_4XX";
  if (/http error 5\d\d|server returned 5\d\d/.test(message)) return "UPSTREAM_HTTP_5XX";
  if (/connection refused/.test(message)) return "UPSTREAM_CONNECTION_REFUSED";
  if (/timed out|timeout/.test(message)) return "UPSTREAM_TIMEOUT";
  if (/could not resolve|name or service not known/.test(message)) return "UPSTREAM_DNS_ERROR";
  if (/invalid data found|could not find codec parameters|matches no streams|does not contain any stream/.test(message)) return "UNSUPPORTED_OR_INVALID_MEDIA";
  if (/permission denied|access denied/.test(message)) return "UPSTREAM_ACCESS_DENIED";
  return "FFMPEG_INPUT_ERROR";
}

function safeFfmpegDiagnostic(value, target) {
  let message = String(value || "").replace(/[\r\n]+/g, " ").trim();
  if (target) message = message.split(target).join("[source]");
  message = message.replace(/https?:\/\/\S+/gi, "[url]");
  message = message.replace(/\bBearer\s+\S+/gi, "Bearer [redacted]");
  message = message.replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, "[host]");
  message = message.replace(/[?&](?:token|key|auth|sig|signature|expires|password)=[^&\s]+/gi, "[secret]");
  return message.slice(0, 220);
}

async function readJsonBody(req, maxBytes = 65536) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > maxBytes) {
      const error = new Error("Cuerpo demasiado grande");
      error.statusCode = 413;
      throw error;
    }
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    const error = new Error("JSON inválido");
    error.statusCode = 400;
    throw error;
  }
}

// Sesiones activas: sid → { dir, ffmpeg, lastAccess, target }
const sessions = new Map();
const byTarget = new Map(); // url → sid (un solo ffmpeg por canal, lo comparten todos)
const byClient = new Map(); // usuario → sesión HLS activa en su navegador
const IDLE_MS = Number(process.env.IDLE_MS || 120000); // 2 min sin espectadores

function cleanup(sid) {
  const s = sessions.get(sid);
  if (!s) return;
  s.closed = true;
  if (s.segmentWatchdog) clearInterval(s.segmentWatchdog);
  try { s.ffmpeg && s.ffmpeg.kill("SIGKILL"); } catch {}
  try { fs.rmSync(s.dir, { recursive: true, force: true }); } catch {}
  sessions.delete(sid);
  if (byTarget.get(s.targetKey) === sid) byTarget.delete(s.targetKey);
  for (const [clientKey, mappedSid] of byClient) {
    if (mappedSid === sid) byClient.delete(clientKey);
  }
  console.log("[cleanup] sesión " + sid + " eliminada");
}

setInterval(() => {
  const now = Date.now();
  for (const [sid, s] of sessions) if (now - s.lastAccess > IDLE_MS) cleanup(sid);
}, 10000);

function spawnFf(sid) {
  const s = sessions.get(sid);
  if (!s || s.closed || s.failed) return;
  const outPath = path.join(s.dir, "live.m3u8");

  // No borrar el manifiesto ni los segmentos en un reinicio:
  // el reproductor sigue leyendo la misma lista mientras FFmpeg reconecta.
  const args = [
    "-hide_banner", "-loglevel", "warning",
    "-y", "-nostdin",
    "-user_agent", s.headers.userAgent || UA,
    ...(s.headers.referer ? ["-referer", s.headers.referer] : []),
    "-reconnect", "1",
    "-reconnect_at_eof", "1",
    "-reconnect_on_network_error", "1",
    "-reconnect_on_http_error", "429,5xx",
    "-reconnect_streamed", "1",
    "-reconnect_delay_max", "8",
    "-rw_timeout", "30000000",
    "-fflags", "+genpts+discardcorrupt",
    "-i", s.target,
    "-map", "0:v:0?", "-map", "0:a:0?",
    "-c:v", "libx264", "-preset", "ultrafast", "-tune", "zerolatency",
    "-threads", "1", "-filter_threads", "1",
    "-vf", "scale=-2:'min(720,ih)'", "-b:v", "1200k", "-maxrate", "1500k", "-bufsize", "3000k",
    "-g", "50", "-sc_threshold", "0",
    "-c:a", "aac", "-b:a", "128k", "-ac", "2",
    "-f", "hls", "-hls_time", "2", "-hls_list_size", "8",
    "-hls_delete_threshold", "6",
    "-hls_flags", "delete_segments+append_list+omit_endlist+discont_start",
    "-hls_segment_filename", path.join(s.dir, "seg%09d.ts"),
    outPath,
  ];
  const ff = spawn("ffmpeg", args);
  s.ffmpeg = ff;
  s.restartRequested = false;
  s.lastError = null;
  s.lastLoggedError = null;

  let stderrBuffer = "";
  ff.stderr.on("data", (data) => {
    stderrBuffer += data.toString();
    const lines = stderrBuffer.split(/\r?\n/);
    stderrBuffer = lines.pop() || "";
    for (const line of lines) {
      if (!/error|failed|invalid|unable|forbidden|http error|option .* not found|unrecognized option|codec parameters|no streams|timed out|refused|denied/i.test(line)) continue;
      const category = classifyFfmpegError(line);
      const diagnostic = safeFfmpegDiagnostic(line, s.target);
      s.lastError = category;
      s.lastErrorDetail = diagnostic;
      if (s.lastLoggedError !== category + ":" + diagnostic) {
        s.lastLoggedError = category + ":" + diagnostic;
        console.warn("[ffmpeg] " + sid + " " + category + " detail=" + diagnostic);
      }
    }
  });

  ff.on("error", (error) => {
    s.lastError = error && error.code ? "FFMPEG_PROCESS_" + error.code : "FFMPEG_PROCESS_ERROR";
    console.error("[ffmpeg] " + sid + " " + s.lastError);
  });

  ff.on("close", (code) => {
    if (s.closed) return;
    s.ffmpeg = null;
    s.restartRequested = false;
    if (Date.now() - s.lastAccess >= IDLE_MS) {
      cleanup(sid);
      return;
    }

    // El cierre provocado por failover no debe reintentar el origen anterior.
    if (s.switchingSource) {
      s.switchingSource = false;
      clearHlsOutput(s);
      console.warn("[failover] " + sid + " iniciando fuente " + (s.sourceIndex + 1) + "/" + s.candidates.length);
      setTimeout(() => spawnFf(sid), 150);
      return;
    }

    if (s.lastGoodSegmentAt && Date.now() - s.lastGoodSegmentAt < 25000) {
      s.restarts = 0;
    }
    s.restarts = (s.restarts || 0) + 1;

    // Dos fallos consecutivos del mismo origen disparan el cambio al siguiente.
    if (s.restarts >= 2 && advanceToNextSource(sid, s.lastError || "FFMPEG_EXIT_" + code)) return;

    const maxRestarts = 4;
    if (s.restarts >= maxRestarts) {
      s.failed = true;
      console.error("[ffmpeg] " + sid + " detenido tras " + s.restarts + " intentos; fuentes agotadas; codigo=" + code + "; causa=" + (s.lastError || "sin_detalle"));
      return;
    }

    const delay = Math.min(8000, 1200 * Math.pow(2, s.restarts - 1));
    console.warn("[ffmpeg] " + sid + " finalizó; codigo=" + code + "; reintento=" + s.restarts + "; causa=" + (s.lastError || "sin_detalle"));
    setTimeout(() => spawnFf(sid), delay);
  });
}

function latestHlsSegmentMtime(session) {
  try {
    const playlistPath = path.join(session.dir, "live.m3u8");
    if (!fs.existsSync(playlistPath)) return 0;
    const lines = fs.readFileSync(playlistPath, "utf8").split(/\r?\n/).map((line) => line.trim());
    if (lines[0] !== "#EXTM3U") return 0;
    const root = path.resolve(session.dir) + path.sep;
    let latest = 0;
    for (const name of lines) {
      if (!name || name.startsWith("#") || name.includes("/") || name.includes("\\") || name === "." || name === "..") continue;
      const segmentPath = path.resolve(session.dir, name);
      if (!segmentPath.startsWith(root)) continue;
      try {
        const stat = fs.statSync(segmentPath);
        if (stat.isFile() && stat.size > 0) latest = Math.max(latest, stat.mtimeMs);
      } catch {}
    }
    return latest;
  } catch {
    return 0;
  }
}

function playlistHasFreshSegment(session, maxAgeMs = 20000) {
  const latest = latestHlsSegmentMtime(session);
  return latest > 0 && Date.now() - latest <= maxAgeMs;
}

function clearHlsOutput(session) {
  try {
    for (const name of fs.readdirSync(session.dir)) {
      if (name === "live.m3u8" || /^seg\d+\.ts$/.test(name)) {
        try { fs.unlinkSync(path.join(session.dir, name)); } catch {}
      }
    }
  } catch {}
}

function advanceToNextSource(sid, reason) {
  const session = sessions.get(sid);
  if (!session || session.closed || session.switchingSource) return false;
  if (!Array.isArray(session.candidates) || session.sourceIndex >= session.candidates.length - 1) return false;

  const nextIndex = session.sourceIndex + 1;
  const next = session.candidates[nextIndex];
  if (!next || !next.url) return false;

  session.sourceIndex = nextIndex;
  session.target = next.url;
  session.headers = next.headers || {};
  session.switchingSource = true;
  session.ready = false;
  session.failed = false;
  session.restarts = 0;
  session.lastGoodSegmentAt = 0;
  session.lastSegmentMtime = 0;
  session.startedAt = Date.now();
  session.restartRequested = false;
  session.lastError = null;
  session.lastErrorDetail = null;

  console.warn("[failover] " + sid + " cambia a fuente " + (nextIndex + 1) + "/" + session.candidates.length + "; motivo=" + reason);
  const process = session.ffmpeg;
  if (process) {
    try { process.kill("SIGTERM"); } catch {}
    const forceKill = setTimeout(() => {
      if (session.ffmpeg === process && session.switchingSource) {
        try { process.kill("SIGKILL"); } catch {}
      }
    }, 4000);
    if (typeof forceKill.unref === "function") forceKill.unref();
  } else {
    session.switchingSource = false;
    clearHlsOutput(session);
    setTimeout(() => spawnFf(sid), 100);
  }
  return true;
}

function startSegmentWatchdog(sid) {
  const s = sessions.get(sid);
  if (!s || s.segmentWatchdog) return;
  s.segmentWatchdog = setInterval(() => {
    if (s.closed || !sessions.has(sid)) {
      clearInterval(s.segmentWatchdog);
      return;
    }

    const latest = latestHlsSegmentMtime(s);
    if (latest > (s.lastSegmentMtime || 0)) {
      s.lastSegmentMtime = latest;
      s.lastGoodSegmentAt = Date.now();
      s.restarts = 0;
      s.restartRequested = false;
    }

    const reference = s.lastGoodSegmentAt || s.startedAt || Date.now();
    const graceMs = s.ready ? 20000 : 15000;
    if (s.ffmpeg && !s.restartRequested && Date.now() - reference > graceMs) {
      s.lastError = "HLS_SEGMENT_STALLED";
      if (advanceToNextSource(sid, "HLS_SEGMENT_STALLED")) return;
      s.restartRequested = true;
      console.warn("[watchdog] " + sid + " lleva demasiado tiempo sin segmentos; reiniciando última fuente disponible");
      const process = s.ffmpeg;
      try { process.kill("SIGTERM"); } catch {}
      const forceKill = setTimeout(() => {
        if (s.ffmpeg === process && s.restartRequested) {
          try { process.kill("SIGKILL"); } catch {}
        }
      }, 5000);
      if (typeof forceKill.unref === "function") forceKill.unref();
    }
  }, 5000);
  if (typeof s.segmentWatchdog.unref === "function") s.segmentWatchdog.unref();
}

function startSession(target, headers = {}, clientKey = "", fallbackSources = []) {
  const candidates = [{ url: target, headers }, ...fallbackSources]
    .filter((candidate, index, all) => candidate && candidate.url &&
      all.findIndex((item) => item.url === candidate.url &&
        (item.headers?.userAgent || "") === (candidate.headers?.userAgent || "") &&
        (item.headers?.referer || "") === (candidate.headers?.referer || "")) === index);
  const targetKey = candidates.map((candidate) =>
    candidate.url + "\n" + (candidate.headers?.userAgent || "") + "\n" + (candidate.headers?.referer || "")
  ).join("\n---candidate---");

  // Si este usuario cambia de canal/origen, soltar su sesión anterior.
  // Si otros espectadores siguen usándola, no se interrumpe su reproducción.
  if (clientKey) {
    const previousSid = byClient.get(clientKey);
    if (previousSid && sessions.has(previousSid)) {
      const previous = sessions.get(previousSid);
      if (previous && previous.targetKey !== targetKey) {
        byClient.delete(clientKey);
        if (previous.clients instanceof Set) {
          previous.clients.delete(clientKey);
          if (previous.clients.size === 0) cleanup(previousSid);
        } else {
          cleanup(previousSid);
        }
      }
    }
  }

  const existing = byTarget.get(targetKey);
  if (existing && sessions.has(existing)) {
    const current = sessions.get(existing);
    const ageMs = Date.now() - (current.startedAt || 0);
    const readyAndFresh = current.ready && playlistHasFreshSegment(current);
    const stillStarting = !current.ready && !current.failed && !current.closed &&
      current.ffmpeg && ageMs < 33000;

    if (readyAndFresh || stillStarting) {
      current.lastAccess = Date.now();
      if (clientKey) {
        if (!(current.clients instanceof Set)) current.clients = new Set();
        current.clients.add(clientKey);
        byClient.set(clientKey, existing);
      }
      return existing;
    }

    console.warn("[session] reemplazando sesión obsoleta " + existing + "; lista_fresca=" + readyAndFresh + "; edad_ms=" + ageMs);
    cleanup(existing);
  }

  const sid = randomUUID();
  const dir = path.join(TMPDIR, "hls_" + sid);
  fs.mkdirSync(dir, { recursive: true });
  const now = Date.now();
  sessions.set(sid, {
    dir, target, targetKey, headers, candidates, sourceIndex: 0,
    startedAt: now, lastAccess: now,
    closed: false, failed: false, ready: false, restarts: 0,
    lastGoodSegmentAt: 0, lastSegmentMtime: 0, restartRequested: false,
    switchingSource: false,
    clients: new Set(clientKey ? [clientKey] : []),
  });
  byTarget.set(targetKey, sid);
  if (clientKey) byClient.set(clientKey, sid);
  spawnFf(sid);
  startSegmentWatchdog(sid);
  let host = "origen desconocido";
  try { host = new URL(target).hostname; } catch {}
  console.log("[session] iniciada " + sid + " para " + host + "; encabezados=" + Boolean(headers.userAgent || headers.referer));
  return sid;
}

function waitForFile(filePath, timeout = 15000) {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const check = () => {
      try {
        if (fs.existsSync(filePath) && fs.statSync(filePath).size > 0) return resolve();
      } catch {}
      if (Date.now() - start > timeout) return reject(new Error("timeout esperando archivo"));
      setTimeout(check, 300);
    };
    check();
  });
}

// No anunciar HLS listo solo porque FFmpeg creó el archivo: puede estar vacío,
// truncado o todavía no tener segmentos. Esperar una lista completa y al menos
// un segmento real evita devolver manifiestos que el reproductor no puede usar.
function waitForPlaylist(filePath, timeout = 30000, session = null) {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const dir = path.dirname(filePath);
    const check = () => {
      if (session && (session.failed || session.closed)) {
        return reject(new Error(session.lastError || "FFMPEG_SOURCE_FAILED"));
      }
      try {
        if (fs.existsSync(filePath)) {
          const manifest = fs.readFileSync(filePath, "utf8");
          const lines = manifest.split(/\r?\n/).map((line) => line.trim());
          const hasHeader = lines[0] === "#EXTM3U";
          const hasSegments = lines.some((line) => line.startsWith("#EXTINF:"));
          const segmentNames = lines.filter((line) => line && !line.startsWith("#"));
          const hasWrittenSegment = segmentNames.some((name) => {
            if (name.includes("/") || name.includes("\\") || name === "." || name === "..") return false;
            const segmentPath = path.resolve(dir, name);
            if (!segmentPath.startsWith(path.resolve(dir) + path.sep)) return false;
            try { return fs.statSync(segmentPath).isFile() && fs.statSync(segmentPath).size > 0; }
            catch { return false; }
          });
          if (hasHeader && hasSegments && segmentNames.length > 0 && hasWrittenSegment) return resolve();
        }
      } catch {}
      if (Date.now() - start > timeout) return reject(new Error("timeout esperando lista HLS válida y segmento"));
      setTimeout(check, 350);
    };
    check();
  });
}

// Relé genérico: abre cualquier señal http/https (IPs, puertos raros) y la
// reenvía tal cual, como haría VLC. GET /fetch?u=<url> + Authorization: Bearer <RELAY_KEY>
async function relayFetch(req, res, url) {
  if (!requireRelayAuth(req, res)) return;
  const target = url.searchParams.get("u") || "";
  if (!/^https?:\/\//i.test(target)) {
    res.writeHead(400, CORS);
    res.end("Falta u=");
    return;
  }
  const ac = new AbortController();
  req.on("close", () => ac.abort());
  try {
    const r = await fetch(target, {
      headers: { "user-agent": UA, accept: "*/*" },
      redirect: "follow",
      signal: ac.signal,
    });
    res.writeHead(r.status, {
      ...CORS,
      "content-type": r.headers.get("content-type") || "application/octet-stream",
    });
    if (!r.body) { res.end(); return; }
    for await (const chunk of r.body) {
      if (!res.write(chunk)) await new Promise((ok) => res.once("drain", ok));
    }
    res.end();
  } catch {
    if (!res.headersSent) res.writeHead(502, CORS);
    res.end();
  }
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://localhost:${PORT}`);

  // Health check
  if (url.pathname === "/" || url.pathname === "") {
    res.writeHead(200);
    res.end("Proxy HLS activo ✓");
    return;
  }

  // Para VLC: GET /play/local1.m3u8 -> arranca el canal y entrega la lista directa
  const play = url.pathname.match(/^\/play\/([a-z0-9]+)(\.m3u8)?$/i);
  if (play) {
    if (!requireRelayAuth(req, res)) return;
    const target = ALLOWED[play[1]];
    if (!target) { res.writeHead(404, CORS); res.end("Canal no encontrado"); return; }
    const sid = startSession(target);
    try {
      const session = sessions.get(sid);
      if (!session) throw new Error("Sesión de retransmisión no disponible");
      await waitForPlaylist(path.join(session.dir, "live.m3u8"), 35000, session);
      session.ready = true;
      res.writeHead(302, { ...CORS, location: `/hls/${sid}/live.m3u8` });
      res.end();
    } catch {
      res.writeHead(502, CORS);
      res.end("El canal no arrancó. Revisa /status");
    }
    return;
  }

  // Protected diagnostics: Authorization: Bearer <RELAY_KEY>
  if (url.pathname === "/status") {
    if (!requireRelayAuth(req, res)) return;
    const out = [...sessions].map(([sid, x]) => {
      let upstreamHost = "unknown";
      try { upstreamHost = new URL(x.target).hostname; } catch {}
      return {
        sid,
        upstreamHost,
        sourceNumber: (x.sourceIndex || 0) + 1,
        sourceCount: Array.isArray(x.candidates) ? x.candidates.length : 1,
        restarts: x.restarts || 0,
        error: x.lastError || null,
        detail: x.lastErrorDetail || null,
        hasFreshSegment: playlistHasFreshSegment(x),
      };
    });
    res.writeHead(200, { ...CORS, "content-type": "application/json" });
    res.end(JSON.stringify(out, null, 2));
    return;
  }

  // Relé genérico: GET /fetch?u=<url> requires Authorization: Bearer
  if (url.pathname === "/fetch") {
    await relayFetch(req, res, url);
    return;
  }

  // Prefer POST /start + Bearer + JSON {"u":"https://..."} for arbitrary sources.
  // GET /start?id=local1 remains available for preapproved channels.
  if (url.pathname === "/start") {
    if (!requireRelayAuth(req, res)) return;
    if (req.method === "POST") {
      let body;
      try {
        body = await readJsonBody(req);
      } catch (error) {
        res.writeHead(error.statusCode || 400, CORS);
        res.end(error.statusCode === 413 ? "Cuerpo demasiado grande" : "JSON inválido");
        return;
      }
      const clientKey = body && body.clientKey !== undefined ? body.clientKey : "";
      if (clientKey && (typeof clientKey !== "string" || !/^[a-f0-9]{64}$/i.test(clientKey))) {
        res.writeHead(400, CORS);
        res.end("Identificador de sesión inválido");
        return;
      }

      const rawSources = Array.isArray(body && body.sources)
        ? body.sources
        : [{ u: body && body.u, headers: body && body.headers }];
      if (!rawSources.length || rawSources.length > 12) {
        res.writeHead(400, CORS);
        res.end(JSON.stringify({ error: "Se requiere entre 1 y 12 fuentes válidas" }));
        return;
      }

      const candidates = [];
      const seenCandidates = new Set();
      for (const item of rawSources) {
        const u = item && typeof item.u === "string" ? item.u : "";
        let parsed;
        try { parsed = new URL(u); } catch {}
        if (!parsed || !["http:", "https:"].includes(parsed.protocol)) continue;

        let requestHeaders;
        try { requestHeaders = parseInputHeaders(item && item.headers); }
        catch (error) {
          res.writeHead(error.statusCode || 400, CORS);
          res.end(error.message || "Encabezados inválidos");
          return;
        }

        const candidateKey = parsed.href + "\n" + (requestHeaders.userAgent || "") + "\n" + (requestHeaders.referer || "");
        if (!seenCandidates.has(candidateKey)) {
          seenCandidates.add(candidateKey);
          candidates.push({ url: parsed.href, headers: requestHeaders });
        }
      }
      if (!candidates.length) {
        res.writeHead(400, CORS);
        res.end(JSON.stringify({ error: "Ninguna fuente usa una URL http/https válida" }));
        return;
      }

      const first = candidates[0];
      const sid = startSession(first.url, first.headers, clientKey, candidates.slice(1));
      const session = sessions.get(sid);
      if (!session) {
        res.writeHead(502, { ...CORS, "content-type": "application/json" });
        res.end(JSON.stringify({ error: "No se pudo crear la sesión HLS" }));
        return;
      }
      try {
        await waitForPlaylist(path.join(session.dir, "live.m3u8"), 35000, session);
        session.ready = true;
        session.lastSegmentMtime = latestHlsSegmentMtime(session);
        session.lastGoodSegmentAt = Date.now();
      } catch (error) {
        const reason = session.lastError || (error && error.message) || "HLS_NOT_READY";
        console.warn(`[session] ${sid} no produjo HLS; causa=${reason}; se descarta para el próximo intento`);
        cleanup(sid);
        res.writeHead(502, { ...CORS, "content-type": "application/json" });
        res.end(JSON.stringify({ error: "La fuente no entregó una lista HLS con segmentos reproducibles" }));
        return;
      }
      res.writeHead(200, { ...CORS, "content-type": "application/json" });
      res.end(JSON.stringify({ sid, playlist: `/hls/${sid}/live.m3u8` }));
      return;
    }

    if (req.method !== "GET") {
      res.writeHead(405, { ...CORS, allow: "GET, POST" });
      res.end("Método no permitido");
      return;
    }

    const id = url.searchParams.get("id");
    let target = id ? ALLOWED[id] : null;
    const u = url.searchParams.get("u");
    if (!target && u) {
      let parsed;
      try { parsed = new URL(u); } catch {}
      if (parsed && ["http:", "https:"].includes(parsed.protocol)) target = parsed.href;
    }
    if (!target) {
      res.writeHead(404, CORS);
      res.end(JSON.stringify({ error: "Canal no encontrado" }));
      return;
    }
    const sid = startSession(target);
    res.writeHead(200, { ...CORS, "content-type": "application/json" });
    res.end(JSON.stringify({ sid, playlist: `/hls/${sid}/live.m3u8` }));
    return;
  }
  // Mantener prendido sin reproducir: GET /ping/:sid
  const ping = url.pathname.match(/^\/ping\/([^/]+)$/);
  if (ping) {
    if (!requireRelayAuth(req, res)) return;
    const s = sessions.get(ping[1]);
    if (s) s.lastAccess = Date.now();
    res.writeHead(s ? 204 : 404, CORS); res.end(); return;
  }

  // Servir archivos HLS: GET /hls/:sid/live.m3u8 o /hls/:sid/seg000.ts
  const hlsMatch = url.pathname.match(/^\/hls\/([^/]+)\/(.+)$/);
  if (hlsMatch) {
    const sid = hlsMatch[1];
    const file = hlsMatch[2];
    const s = sessions.get(sid);

    if (!s) {
      res.writeHead(404, CORS);
      res.end("Sesión no encontrada");
      return;
    }

    s.lastAccess = Date.now();
    if (file.includes("..") || file.includes("/")) { res.writeHead(400, CORS); res.end(); return; }
    const filePath = path.join(s.dir, file);

    try {
      if (file.endsWith(".m3u8")) await waitForPlaylist(filePath, 20000);
      else await waitForFile(filePath, 15000);
      const data = fs.readFileSync(filePath);
      const ct = file.endsWith(".m3u8")
        ? "application/vnd.apple.mpegurl"
        : "video/mp2t";
      res.writeHead(200, {
        ...CORS,
        "content-type": ct,
        "access-control-expose-headers": "*",
        "cache-control": file.endsWith(".m3u8") ? "no-store, no-cache, must-revalidate" : "public, max-age=30",
      });
      res.end(data);
    } catch (e) {
      res.writeHead(502, CORS);
      res.end("Archivo no disponible aún");
    }
    return;
  }

  res.writeHead(400, CORS);
  res.end("Usa /play/winsport.m3u8, /play/local1.m3u8 o /play/local2.m3u8");
});

const versionCheck = spawn("ffmpeg", ["-hide_banner", "-version"]);
let versionFirstLine = "";
versionCheck.stdout.on("data", (data) => {
  if (!versionFirstLine) versionFirstLine = data.toString().split(/\\r?\\n/)[0].trim();
});
versionCheck.on("close", () => {
  console.log("[ffmpeg] versión instalada: " + (versionFirstLine || "no disponible"));
});
versionCheck.on("error", () => {
  console.error("[ffmpeg] no se pudo ejecutar ffmpeg -version");
});

server.listen(PORT, () => console.log(`Proxy HLS corriendo en puerto ${PORT}`));
