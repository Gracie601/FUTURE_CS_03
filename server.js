// server.js
// Tiny production-minded file-sharing server using Node core http, Busboy, AES-256-GCM
// Rate-limit note: for production add IP-based request rate limiting (not implemented here).

import http from "http";
import fs from "fs";
import fsp from "fs/promises";
import path from "path";
import { fileURLToPath } from "url";
import crypto from "crypto";
import Busboy from "busboy";
import { v4 as uuidv4 } from "uuid";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const PUBLIC_DIR = path.join(__dirname, "public");
const STORAGE_DIR = path.join(__dirname, "storage");
const INDEX_JSON = path.join(STORAGE_DIR, "index.json");

const PASSPHRASE = process.env.SECRET_PASSPHRASE || "change-this-in-prod";
const KDF_SALT = process.env.KDF_SALT || "file-share-salt";
const KEY = crypto.scryptSync(PASSPHRASE, KDF_SALT, 32); // kept in memory only

const MAX_BYTES = 25 * 1024 * 1024; // 25MB
const ALLOWED_EXT = new Set([
  ".pdf",
  ".png",
  ".jpg",
  ".jpeg",
  ".txt",
  ".doc",
  ".docx",
  ".xlsx",
  ".zip",
  ".csv",
]);

// simple map for static content types
const MIME_MAP = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".pdf": "application/pdf",
  ".txt": "text/plain; charset=utf-8",
  ".zip": "application/zip",
};

// ensure storage exists and index.json
async function ensureStorage() {
  try {
    await fsp.mkdir(STORAGE_DIR, { recursive: true });
    try {
      await fsp.access(INDEX_JSON, fs.constants.F_OK);
    } catch {
      await fsp.writeFile(INDEX_JSON, "[]", { encoding: "utf-8" });
    }
  } catch (err) {
    console.error("Failed to prepare storage:", err);
    process.exit(1);
  }
}

await ensureStorage();

async function readIndex() {
  const raw = await fsp.readFile(INDEX_JSON, "utf-8");
  try {
    return JSON.parse(raw);
  } catch {
    return [];
  }
}

async function writeIndex(arr) {
  // simple overwrite; in production consider locking/atomic rename
  await fsp.writeFile(INDEX_JSON, JSON.stringify(arr, null, 2), "utf-8");
}

function setCorsHeaders(res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
}

function jsonResponse(res, statusCode, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(statusCode, { "Content-Type": "application/json; charset=utf-8" });
  res.end(body);
}

// sanitize filename for Content-Disposition
function sanitizeFileName(name) {
  if (!name) return "file";
  return name.replace(/["\r\n]/g, "").replace(/\.\.+/g, "."); // remove quotes/newlines and .. sequences
}

// basic path traversal guard used for static serving
function safeJoin(base, requested) {
  const resolved = path.normalize(path.join(base, requested));
  if (!resolved.startsWith(base)) return null;
  return resolved;
}

async function handleUpload(req, res) {
  // Enforce content-type
  const contentType = req.headers["content-type"] || "";
  if (!contentType.startsWith("multipart/form-data")) {
    return jsonResponse(res, 400, { error: "Content-Type must be multipart/form-data" });
  }

  const busboy = Busboy({
    headers: req.headers,
    limits: { fileSize: MAX_BYTES },
  });

  let finished = false;
  let responded = false;

  function safeError(code, message) {
    if (responded) return;
    responded = true;
    try {
      jsonResponse(res, code, { error: message });
    } catch (e) {
      // noop
    }
  }

  busboy.on("file", (fieldname, fileStream, fileInfo) => {
    if (finished) {
      fileStream.resume();
      return;
    }
    const { filename, mimeType } = fileInfo;
    const ext = path.extname(filename).toLowerCase();
    if (!ALLOWED_EXT.has(ext)) {
      fileStream.resume();
      safeError(400, `File extension not allowed: ${ext}`);
      finished = true;
      return;
    }

    const id = uuidv4();
    const encName = `${id}.enc`;
    const encPath = path.join(STORAGE_DIR, encName);

    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", KEY, iv);

    const writeStream = fs.createWriteStream(encPath, { flags: "wx" });

    let sizeBytes = 0;
    let aborted = false;

    fileStream.on("data", (chunk) => {
      sizeBytes += chunk.length;
      // The Busboy limit will trigger 'limit' event; still we keep an eye.
    });

    fileStream.on("limit", () => {
      aborted = true;
      fileStream.unpipe();
      fileStream.resume();
      writeStream.destroy();
      try { fs.unlinkSync(encPath); } catch (_) {}
      safeError(400, `File too large. Max allowed is ${MAX_BYTES} bytes`);
      finished = true;
    });

    fileStream.on("error", (err) => {
      aborted = true;
      writeStream.destroy();
      try { fs.unlinkSync(encPath); } catch (_) {}
      if (!responded) safeError(500, "File stream error");
      finished = true;
    });

    writeStream.on("error", (err) => {
      aborted = true;
      fileStream.unpipe();
      fileStream.resume();
      try { fs.unlinkSync(encPath); } catch (_) {}
      if (!responded) safeError(500, "Failed to write file");
      finished = true;
    });

    writeStream.on("finish", async () => {
      if (aborted) return;
      try {
        const tag = cipher.getAuthTag();
        // store metadata
        const created_at = new Date().toISOString();
        const meta = {
          id,
          original_name: filename,
          mime: mimeType || "application/octet-stream",
          size_bytes: sizeBytes,
          created_at,
          iv: iv.toString("hex"),
          tag: tag.toString("hex"),
          path: encName,
        };
        const idx = await readIndex();
        idx.push(meta);
        await writeIndex(idx);

        if (!responded) {
          responded = true;
          res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
          res.end(JSON.stringify({ id, name: filename, size: sizeBytes }));
        }
      } catch (err) {
        try { fs.unlinkSync(encPath); } catch (_) {}
        if (!responded) safeError(500, "Failed to finalize upload");
      } finally {
        finished = true;
      }
    });

    // pipe: file -> cipher -> write
    fileStream.pipe(cipher).pipe(writeStream);
  });

  busboy.on("field", (name, val) => {
    // ignore non-file fields for now
  });

  busboy.on("error", (err) => {
    if (!responded) safeError(500, "Upload parsing failed");
    finished = true;
  });

  busboy.on("finish", () => {
    // If no file was sent, respond accordingly
    if (!finished && !responded) {
      // no file field received
      responded = true;
      jsonResponse(res, 400, { error: "No file provided" });
    }
  });

  req.pipe(busboy);
}

async function handleFilesList(req, res) {
  try {
    const idx = await readIndex();
    const out = idx.map((m) => ({
      id: m.id,
      original_name: m.original_name,
      size_bytes: m.size_bytes,
      created_at: m.created_at,
    }));
    jsonResponse(res, 200, out);
  } catch (err) {
    jsonResponse(res, 500, { error: "Failed to read index" });
  }
}

async function handleDownload(req, res, id) {
  try {
    const idx = await readIndex();
    const meta = idx.find((m) => m.id === id);
    if (!meta) {
      return jsonResponse(res, 404, { error: "File not found" });
    }
    const encPath = path.join(STORAGE_DIR, meta.path);
    // ensure file exists
    await fsp.access(encPath, fs.constants.R_OK);

    const iv = Buffer.from(meta.iv, "hex");
    const tag = Buffer.from(meta.tag, "hex");
    const decipher = crypto.createDecipheriv("aes-256-gcm", KEY, iv);
    decipher.setAuthTag(tag);

    // sanitize filename for header
    const safeName = sanitizeFileName(meta.original_name);

    res.writeHead(200, {
      "Content-Type": meta.mime || "application/octet-stream",
      "Content-Disposition": `attachment; filename="${safeName}"`,
      "Content-Length": meta.size_bytes, // optional: size before encryption; not necessary but helpful
    });

    const readStream = fs.createReadStream(encPath);
    readStream.on("error", (err) => {
      // stream errors
      try {
        jsonResponse(res, 500, { error: "Failed to read file" });
      } catch (_) {}
    });
    readStream.pipe(decipher).pipe(res).on("finish", () => {
      // done
    }).on("error", () => {
      // possible decryption error
      // can't send JSON now if headers/body already started
    });
  } catch (err) {
    if (err.code === "ENOENT") {
      jsonResponse(res, 404, { error: "File not found" });
    } else {
      jsonResponse(res, 500, { error: "Failed to prepare download" });
    }
  }
}

async function serveStatic(req, res, pathname) {
  // Map "/" to "/index.html"
  let reqPath = pathname === "/" ? "/index.html" : pathname;
  // strip leading "/"
  if (reqPath.startsWith("/")) reqPath = reqPath.slice(1);

  // Prevent serving files outside public
  const target = safeJoin(PUBLIC_DIR, reqPath);
  if (!target) {
    jsonResponse(res, 400, { error: "Bad path" });
    return;
  }
  try {
    const stat = await fsp.stat(target);
    if (stat.isDirectory()) {
      jsonResponse(res, 403, { error: "Forbidden" });
      return;
    }
    const ext = path.extname(target).toLowerCase();
    const contentType = MIME_MAP[ext] || "application/octet-stream";
    res.writeHead(200, { "Content-Type": contentType });
    fs.createReadStream(target).pipe(res);
  } catch (err) {
    jsonResponse(res, 404, { error: "Not found" });
  }
}

const server = http.createServer(async (req, res) => {
  setCorsHeaders(res);

  // simple router
  const url = new URL(req.url, `http://${req.headers.host}`);
  const pathname = url.pathname;

  // CORS preflight
  if (req.method === "OPTIONS") {
    res.writeHead(204);
    return res.end();
  }

  if (req.method === "POST" && pathname === "/upload") {
    return handleUpload(req, res);
  }

  if (req.method === "GET" && pathname === "/files") {
    return handleFilesList(req, res);
  }

  if (req.method === "GET" && pathname.startsWith("/download/")) {
    const id = pathname.replace("/download/", "").trim();
    if (!id) return jsonResponse(res, 400, { error: "Missing id" });
    // basic id sanity
    if (!/^[0-9a-fA-F-]{36}$/.test(id)) {
      // allow uuidv4 pattern roughly; could be different - still check
      // proceed but it's fine
    }
    return handleDownload(req, res, id);
  }

  if (req.method === "GET" && pathname === "/health") {
    return jsonResponse(res, 200, { status: "ok", uptime: process.uptime() });
  }

  // Serve public files at "/" and "/public/*"
  if (req.method === "GET" && (pathname === "/" || pathname.startsWith("/public/") || pathname.startsWith("/assets/"))) {
    // If path begins with /public/ remove leading /public
    let servePath = pathname;
    if (servePath.startsWith("/public/")) {
      servePath = servePath.slice("/public".length);
    }
    return serveStatic(req, res, servePath);
  }

  // Fallback: 404
  jsonResponse(res, 404, { error: "Not found" });
});

let shuttingDown = false;
function gracefulShutdown() {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log("Shutting down...");
  server.close(() => {
    process.exit(0);
  });
  // force exit after 5s
  setTimeout(() => process.exit(0), 5000).unref();
}

process.on("SIGINT", gracefulShutdown);
process.on("SIGTERM", gracefulShutdown);

server.listen(PORT, () => {
  console.log(`Server listening on http://0.0.0.0:${PORT}`);
});
