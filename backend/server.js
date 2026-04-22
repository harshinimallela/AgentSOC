import express from "express";
import axios from "axios";
import cors from "cors";
import dotenv from "dotenv";
import rateLimit from "express-rate-limit";
import helmet from "helmet";

dotenv.config();

const app = express();
app.use(helmet({ contentSecurityPolicy: false }));

const ALLOWED = (process.env.ALLOWED_ORIGINS || "http://localhost:5173").split(",");
app.use(cors({ origin: ALLOWED, credentials: true, methods: ["GET","POST","DELETE"], allowedHeaders: ["Content-Type","Authorization"] }));
app.use(express.json({ limit: "10mb" }));

const scanLimiter = rateLimit({ windowMs: 60_000, max: 15 });

const AGENT_URL    = process.env.AGENT_SERVICE_URL || "http://agent-service:8001";
const API_KEY      = process.env.API_KEY_SECRET || "";
const SCAN_TIMEOUT = parseInt(process.env.SCAN_TIMEOUT || "180000");
const MAX_HISTORY  = 50;

let scanHistory = [];

function validateTarget(t) {
  if (!t || typeof t !== "string" || t.length > 255) throw new Error("Invalid target");
  if (!/^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?$|^(?:\d{1,3}\.){3}\d{1,3}$/.test(t))
    throw new Error("Invalid domain or IP");
  return t.trim().toLowerCase();
}

function writeSSE(res, data) { res.write(`data: ${JSON.stringify(data)}\n\n`); }

app.get("/health", (_, res) => res.json({ status: "healthy", history: scanHistory.length }));

// ── SCAN — byte-by-byte SSE proxy ────────────────────────────────────────────
app.get("/scan", scanLimiter, async (req, res) => {
  let target;
  try { target = validateTarget(req.query.target); }
  catch (e) { return res.status(400).json({ error: e.message }); }

  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache");
  res.setHeader("Connection", "keep-alive");
  res.setHeader("X-Accel-Buffering", "no");
  res.flushHeaders();

  const counts = { critical:0, high:0, medium:0, low:0, total:0 };
  const startTime = Date.now();
  let buf = "";

  try {
    const upstream = await axios.get(`${AGENT_URL}/scan`, {
      params: { target },
      headers: API_KEY ? { Authorization: `Bearer ${API_KEY}` } : {},
      timeout: SCAN_TIMEOUT,
      responseType: "stream",
    });

    upstream.data.on("data", chunk => {
      buf += chunk.toString("utf8");
      const lines = buf.split("\n");
      buf = lines.pop() ?? "";
      for (const line of lines) {
        if (!line.startsWith("data: ")) continue;
        const raw = line.slice(6).trim();
        if (!raw) continue;
        try {
          const evt = JSON.parse(raw);
          const s = (evt.severity || "low").toLowerCase();
          if (s in counts) counts[s]++;
          counts.total++;
        } catch {}
        res.write(`${line}\n\n`);
      }
    });

    upstream.data.on("end", () => {
      if (buf.startsWith("data: ")) res.write(`${buf}\n\n`);
      const duration = Date.now() - startTime;
      scanHistory.unshift({ target, duration, timestamp: new Date().toISOString(), ...counts });
      if (scanHistory.length > MAX_HISTORY) scanHistory = scanHistory.slice(0, MAX_HISTORY);
      writeSSE(res, { status:"done", agent:"system", step:"complete", duration });
      res.end();
    });

    upstream.data.on("error", err => {
      writeSSE(res, { agent:"system", step:"error", content: err.message, status:"error", severity:"high" });
      res.end();
    });

    req.on("close", () => upstream.data.destroy());

  } catch (err) {
    writeSSE(res, { agent:"system", step:"error", content:`Agent service unreachable: ${err.message}`, status:"error", severity:"critical" });
    res.end();
  }
});

app.post("/explain", async (req, res) => {
  try {
    const r = await axios.post(`${AGENT_URL}/explain`, req.body, { timeout: 30_000 });
    res.json(r.data);
  } catch { res.status(500).json({ error: "Explain failed" }); }
});

app.get("/history", (_, res) => res.json({ history: scanHistory }));
app.get("/report",  (_, res) => {
  if (!scanHistory.length) return res.json({ summary:"No scans yet", risk:"UNKNOWN" });
  const l = scanHistory[0];
  res.json({ summary:`Assessment of ${l.target}`, risk: l.critical>0?"CRITICAL":l.high>0?"HIGH":l.medium>2?"MEDIUM":"LOW", stats:l });
});

const PORT = process.env.PORT || 3001;
app.listen(PORT, () => console.log(`AgentSOC backend on :${PORT}`));
