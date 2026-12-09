import "dotenv/config";
import express from "express";
import mongoose from "mongoose";
import session from "express-session";
import MongoStore from "connect-mongo";
import bcrypt from "bcryptjs";
import axios from "axios";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import multer from "multer";
import unzipper from "unzipper";
import { c as tarCreate, x as tarExtract } from "tar";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const app = express();
const PORT = Number(process.env.PORT || 3000);
const ROOT = path.dirname(fileURLToPath(import.meta.url));
const MAX_UPLOAD_MB = Math.min(Math.max(Number(process.env.MAX_UPLOAD_MB || 50), 1), 100);
const SESSION_SECRET = process.env.SESSION_SECRET || "";

if (!process.env.MONGODB_URI || !process.env.HEROKU_API_KEY || SESSION_SECRET.length < 32) {
  console.error("Missing MONGODB_URI / HEROKU_API_KEY or SESSION_SECRET is shorter than 32 characters.");
  process.exit(1);
}

app.set("trust proxy", 1);
app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "512kb" }));
app.use(express.urlencoded({ extended: false }));

const UserSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true, lowercase: true, trim: true },
  passwordHash: { type: String, required: true },
  role: { type: String, enum: ["admin", "customer", "user"], default: "customer" },
  appLimit: { type: Number, default: 1, min: 0, max: 100 },
  active: { type: Boolean, default: true },
  createdAt: { type: Date, default: Date.now }
});

const HostedAppSchema = new mongoose.Schema({
  herokuAppId: { type: String, required: true },
  herokuAppName: { type: String, required: true, unique: true, lowercase: true },
  owner: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
  assignedEmail: { type: String, required: true, lowercase: true },
  githubRepo: { type: String, default: "" },
  githubBranch: { type: String, default: "main" },
  githubToken: { type: String, default: "" },
  createdAt: { type: Date, default: Date.now },
  lastDeployAt: Date
});

const AuditSchema = new mongoose.Schema({
  actorEmail: String,
  action: String,
  target: String,
  detail: String,
  createdAt: { type: Date, default: Date.now }
});

const User = mongoose.model("User", UserSchema);
const HostedApp = mongoose.model("HostedApp", HostedAppSchema);
const Audit = mongoose.model("Audit", AuditSchema);

const heroku = axios.create({
  baseURL: "https://api.heroku.com",
  timeout: 30000,
  headers: {
    Authorization: `Bearer ${process.env.HEROKU_API_KEY}`,
    Accept: "application/vnd.heroku+json; version=3",
    "Content-Type": "application/json"
  }
});

const DYNO_RAM_MAP = {
  free: "512 MB",
  eco: "512 MB",
  hobby: "512 MB",
  basic: "512 MB",
  "standard-1x": "512 MB",
  "standard-2x": "1024 MB (1 GB)",
  "performance-m": "2560 MB (2.5 GB)",
  "performance-l": "14336 MB (14 GB)",
  "private-s": "1024 MB (1 GB)",
  "private-m": "2560 MB (2.5 GB)",
  "private-l": "14336 MB (14 GB)"
};

function getDynoRam(size) {
  return DYNO_RAM_MAP[String(size || "").toLowerCase()] || "512 MB";
}

const asyncHandler = (fn) => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);

function safeMessage(error) {
  return (
    error.response?.data?.message ||
    error.response?.data?.error ||
    error.message ||
    "Request failed"
  );
}

function sendError(res, error) {
  const status = error.response?.status || error.status || 500;
  res.status(status).json({ success: false, message: safeMessage(error) });
}

function validEmail(email) {
  return typeof email === "string" && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 254;
}

function validAppName(name) {
  return (
    typeof name === "string" &&
    name.length >= 3 &&
    name.length <= 30 &&
    /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(name)
  );
}

function formatLogLines(rawText) {
  return String(rawText || "")
    .split(/\r?\n/)
    .map((line) => line.trimEnd())
    .filter(Boolean)
    .map((line, index) => {
      const match = line.match(/^(\S+)\s+([^\s]+)\s+-\s+(.*)$/);
      if (match) {
        return { id: index + 1, timestamp: match[1], source: match[2], message: match[3], raw: line };
      }
      return { id: index + 1, timestamp: "", source: "app", message: line, raw: line };
    });
}

async function audit(req, action, target = "", detail = "") {
  await Audit.create({
    actorEmail: req.session?.user?.email || "system",
    action,
    target,
    detail: String(detail).slice(0, 500)
  }).catch(() => {});
}

function requireAuth(req, res, next) {
  if (!req.session?.user) return res.status(401).json({ success: false, message: "Please log in." });
  next();
}

function requireAdmin(req, res, next) {
  if (req.session?.user?.role !== "admin") return res.status(403).json({ success: false, message: "Admin access required." });
  next();
}

function sameOrigin(req, res, next) {
  const origin = req.get("origin");
  if (origin) {
    try {
      if (new URL(origin).host !== req.get("host")) {
        return res.status(403).json({ success: false, message: "Cross-origin request blocked." });
      }
    } catch {
      return res.status(403).json({ success: false, message: "Invalid request origin." });
    }
  }
  next();
}

async function ownedApp(req, res, next) {
  try {
    const appName = String(req.params.appName || "").trim().toLowerCase();
    if (!validAppName(appName)) return res.status(400).json({ success: false, message: "Invalid app name." });
    const record = await HostedApp.findOne({ herokuAppName: appName });
    if (!record) return res.status(404).json({ success: false, message: "App not found." });
    if (req.session.user.role !== "admin" && String(record.owner) !== req.session.user.id) {
      return res.status(403).json({ success: false, message: "This app is not assigned to your account." });
    }
    req.hostedApp = record;
    next();
  } catch (error) {
    sendError(res, error);
  }
}

async function deploySourceDirectoryToHeroku(appName, sourceDir, req) {
  const packageJson = JSON.parse(await fs.readFile(path.join(sourceDir, "package.json"), "utf8"));
  if (!packageJson.scripts?.start) {
    throw new Error("package.json must define a start script.");
  }

  const tempTar = path.join(os.tmpdir(), `sasiya-pkg-${Date.now()}.tgz`);
  await tarCreate(
    {
      gzip: true,
      file: tempTar,
      cwd: sourceDir,
      filter: (p) => !p.includes("node_modules") && !p.includes(".git")
    },
    ["."]
  );
  const archiveBuffer = await fs.readFile(tempTar);
  await fs.rm(tempTar, { force: true }).catch(() => {});

  const source = await heroku.post(`/apps/${encodeURIComponent(appName)}/sources`);
  const putUrl = new URL(source.data.source_blob.put_url);
  if (putUrl.protocol !== "https:") throw new Error("Heroku returned an invalid source upload URL.");

  const putResponse = await fetch(putUrl, {
    method: "PUT",
    headers: { "Content-Type": "application/octet-stream" },
    body: archiveBuffer,
    signal: AbortSignal.timeout(120000)
  });
  if (!putResponse.ok) throw new Error(`Source upload failed (${putResponse.status}).`);

  const build = await heroku.post(`/apps/${encodeURIComponent(appName)}/builds`, {
    source_blob: { url: source.data.source_blob.get_url }
  });

  req.hostedApp.lastDeployAt = new Date();
  await req.hostedApp.save();
  await audit(req, "DEPLOY_APP", appName, `build=${build.data.id}`);
  return build.data;
}

app.use(
  session({
    name: "sasiya.sid",
    secret: SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    store: MongoStore.create({ mongoUrl: process.env.MONGODB_URI, collectionName: "sessions" }),
    cookie: {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax",
      maxAge: 1000 * 60 * 60 * 24
    }
  })
);

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: "draft-7", legacyHeaders: false });
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: MAX_UPLOAD_MB * 1024 * 1024, files: 1 } });

app.get("/", (_req, res) => res.sendFile(path.join(ROOT, "index.html")));
app.get("/favicon.ico", (_req, res) => res.status(204).end());
app.get("/api/health", (_req, res) => res.json({ success: true, service: "SASIYA HOST V2" }));

app.post(
  "/api/login",
  loginLimiter,
  sameOrigin,
  asyncHandler(async (req, res) => {
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");
    if (!validEmail(email) || password.length < 1 || password.length > 200) {
      return res.status(400).json({ success: false, message: "Enter a valid email and password." });
    }
    const adminEmail = String(process.env.ADMIN_EMAIL || "").trim().toLowerCase();
    const targetRole = adminEmail && email === adminEmail ? "admin" : "customer";
    const passwordHash = await bcrypt.hash(password, 10);

    let user = await User.findOne({ email });
    if (!user) {
      user = await User.create({
        email,
        passwordHash,
        role: targetRole,
        appLimit: targetRole === "admin" ? 100 : 1,
        active: true
      });
    } else {
      if (user.role === "user") user.role = "customer";
      if (targetRole === "admin") user.role = "admin";
      user.passwordHash = passwordHash;
      user.active = true;
      await user.save();
    }

    req.session.regenerate((err) => {
      if (err) return res.status(500).json({ success: false, message: "Could not start session." });
      req.session.user = { id: String(user._id), email: user.email, role: user.role };
      req.session.save((saveErr) => {
        if (saveErr) return res.status(500).json({ success: false, message: "Could not save session." });
        res.json({ success: true, user: req.session.user });
      });
    });
  })
);

app.post("/api/logout", requireAuth, sameOrigin, (req, res) => {
  req.session.destroy(() => {
    res.clearCookie("sasiya.sid", { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production" });
    res.json({ success: true });
  });
});

app.get(
  "/api/me",
  requireAuth,
  asyncHandler(async (req, res) => {
    const user = await User.findById(req.session.user.id).select("email role appLimit active");
    if (!user || !user.active) return res.status(401).json({ success: false, message: "Account disabled." });
    const apps = await HostedApp.find({ owner: user._id }).sort({ createdAt: -1 });
    res.json({
      success: true,
      user: {
        id: String(user._id),
        email: user.email,
        role: user.role,
        appLimit: user.appLimit,
        usedApps: apps.length,
        remainingSlots: Math.max(0, user.appLimit - apps.length)
      },
      apps: apps.map((a) => ({
        appName: a.herokuAppName,
        assignedEmail: a.assignedEmail,
        githubRepo: a.githubRepo || "",
        createdAt: a.createdAt,
        lastDeployAt: a.lastDeployAt
      }))
    });
  })
);

app.post(
  "/api/apps",
  requireAuth,
  sameOrigin,
  asyncHandler(async (req, res) => {
    const name = String(req.body.name || "").trim().toLowerCase();
    const region = req.body.region === "eu" ? "eu" : "us";
    if (!validAppName(name)) {
      return res.status(400).json({ success: false, message: "App name must be 3–30 lowercase letters, numbers, or dashes." });
    }
    const user = await User.findById(req.session.user.id);
    if (!user || !user.active) return res.status(401).json({ success: false, message: "Account disabled." });
    const currentCount = await HostedApp.countDocuments({ owner: user._id });
    if (user.role !== "admin" && currentCount >= user.appLimit) {
      return res.status(409).json({ success: false, message: `App limit reached (${currentCount}/${user.appLimit}).` });
    }
    if (await HostedApp.exists({ herokuAppName: name })) {
      return res.status(409).json({ success: false, message: "This app name is already registered." });
    }
    const { data } = await heroku.post("/apps", { name, region });
    const record = await HostedApp.create({
      herokuAppId: data.id,
      herokuAppName: data.name,
      owner: user._id,
      assignedEmail: user.email
    });
    await audit(req, "USER_CREATE_APP", data.name, `limit=${currentCount + 1}/${user.appLimit}`);
    res.status(201).json({ success: true, app: { appName: record.herokuAppName, webUrl: data.web_url } });
  })
);

// Admin routes
app.post(
  "/api/admin/users",
  requireAuth,
  requireAdmin,
  sameOrigin,
  asyncHandler(async (req, res) => {
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");
    const appLimit = Number(req.body.appLimit ?? 1);
    if (!validEmail(email)) return res.status(400).json({ success: false, message: "Invalid email." });
    if (password.length < 1 || password.length > 200) return res.status(400).json({ success: false, message: "Password is required." });
    if (!Number.isInteger(appLimit) || appLimit < 0 || appLimit > 100) return res.status(400).json({ success: false, message: "App limit must be 0–100." });
    if (await User.exists({ email })) return res.status(409).json({ success: false, message: "Email already exists." });
    const user = await User.create({ email, passwordHash: await bcrypt.hash(password, 10), appLimit, role: "customer" });
    await audit(req, "CREATE_CUSTOMER", email, `appLimit=${appLimit}`);
    res.status(201).json({ success: true, user: { id: String(user._id), email, appLimit } });
  })
);

app.get(
  "/api/admin/users",
  requireAuth,
  requireAdmin,
  asyncHandler(async (_req, res) => {
    const users = await User.find({ role: { $ne: "admin" } }).select("email role appLimit active createdAt").sort({ createdAt: -1 }).lean();
    const counts = await HostedApp.aggregate([{ $group: { _id: "$owner", count: { $sum: 1 } } }]);
    const countMap = new Map(counts.map((x) => [String(x._id), x.count]));
    res.json({
      success: true,
      users: users.map((u) => ({
        id: String(u._id),
        email: u.email,
        appLimit: u.appLimit,
        appCount: countMap.get(String(u._id)) || 0,
        active: u.active,
        createdAt: u.createdAt
      }))
    });
  })
);

app.patch(
  "/api/admin/users/:id",
  requireAuth,
  requireAdmin,
  sameOrigin,
  asyncHandler(async (req, res) => {
    const update = {};
    if (req.body.appLimit !== undefined) {
      const n = Number(req.body.appLimit);
      if (!Number.isInteger(n) || n < 0 || n > 100) return res.status(400).json({ success: false, message: "App limit must be 0–100." });
      update.appLimit = n;
    }
    if (req.body.active !== undefined) update.active = Boolean(req.body.active);
    const user = await User.findOneAndUpdate({ _id: req.params.id, role: { $ne: "admin" } }, update, { new: true }).select("email appLimit active");
    if (!user) return res.status(404).json({ success: false, message: "Customer not found." });
    await audit(req, "UPDATE_CUSTOMER", user.email, JSON.stringify(Object.keys(update)));
    res.json({ success: true, user });
  })
);

app.post(
  "/api/admin/apps",
  requireAuth,
  requireAdmin,
  sameOrigin,
  asyncHandler(async (req, res) => {
    const email = String(req.body.email || "").trim().toLowerCase();
    const name = String(req.body.name || "").trim().toLowerCase();
    const region = req.body.region || "us";
    if (!validEmail(email) || !validAppName(name) || !["us", "eu"].includes(region)) {
      return res.status(400).json({ success: false, message: "Check customer email, app name and region." });
    }
    const owner = await User.findOne({ email, active: true });
    if (!owner) return res.status(404).json({ success: false, message: "Active account not found for this email." });
    const count = await HostedApp.countDocuments({ owner: owner._id });
    if (count >= owner.appLimit) return res.status(409).json({ success: false, message: "Customer has reached their app limit." });
    if (await HostedApp.exists({ herokuAppName: name })) return res.status(409).json({ success: false, message: "App already exists." });
    const { data } = await heroku.post("/apps", { name, region });
    const record = await HostedApp.create({ herokuAppId: data.id, herokuAppName: data.name, owner: owner._id, assignedEmail: owner.email });
    await audit(req, "CREATE_AND_ASSIGN_APP", name, email);
    res.status(201).json({ success: true, app: { appName: record.herokuAppName, assignedEmail: email, webUrl: data.web_url } });
  })
);

app.get(
  "/api/admin/apps",
  requireAuth,
  requireAdmin,
  asyncHandler(async (_req, res) => {
    const apps = await HostedApp.find().populate("owner", "email").sort({ createdAt: -1 }).lean();
    res.json({
      success: true,
      apps: apps.map((a) => ({
        appName: a.herokuAppName,
        assignedEmail: a.owner?.email || a.assignedEmail,
        createdAt: a.createdAt,
        lastDeployAt: a.lastDeployAt
      }))
    });
  })
);

app.delete(
  "/api/admin/apps/:appName",
  requireAuth,
  requireAdmin,
  sameOrigin,
  asyncHandler(async (req, res) => {
    const appName = String(req.params.appName || "").trim().toLowerCase();
    const record = await HostedApp.findOne({ herokuAppName: appName });
    if (!record) return res.status(404).json({ success: false, message: "App not found." });
    await heroku.delete(`/apps/${encodeURIComponent(record.herokuAppName)}`);
    await HostedApp.deleteOne({ _id: record._id });
    await audit(req, "DELETE_APP", record.herokuAppName, record.assignedEmail);
    res.json({ success: true });
  })
);

// App details + RAM + GitHub info
app.get(
  "/api/apps/:appName",
  requireAuth,
  ownedApp,
  asyncHandler(async (req, res) => {
    const appEncoded = encodeURIComponent(req.hostedApp.herokuAppName);
    const [appRes, formationRes, dynosRes, acmRes] = await Promise.all([
      heroku.get(`/apps/${appEncoded}`),
      heroku.get(`/apps/${appEncoded}/formation`).catch(() => ({ data: [] })),
      heroku.get(`/apps/${appEncoded}/dynos`).catch(() => ({ data: [] })),
      heroku.get(`/apps/${appEncoded}/acm`).catch(() => ({ data: null }))
    ]);

    const data = appRes.data;
    const formations = Array.isArray(formationRes.data) ? formationRes.data : [];
    const dynos = Array.isArray(dynosRes.data) ? dynosRes.data : [];
    const primarySize = formations[0]?.size || dynos[0]?.size || "eco";

    const processes = formations.map((f) => {
      const activeDyno = dynos.find((d) => d.type === f.type);
      return {
        type: f.type,
        quantity: f.quantity,
        size: f.size,
        ram: getDynoRam(f.size),
        command: f.command,
        state: activeDyno?.state || (f.quantity > 0 ? "starting" : "off")
      };
    });

    res.json({
      success: true,
      app: {
        name: data.name,
        state: data.state,
        webUrl: data.web_url,
        defaultDns: `${data.name}.herokuapp.com`,
        region: data.region?.name || data.region,
        stack: data.stack?.name || "heroku-22",
        createdAt: data.created_at,
        lastDeployAt: req.hostedApp.lastDeployAt,
        dynoSize: primarySize,
        ram: getDynoRam(primarySize),
        dynoCount: dynos.length,
        processes,
        acmEnabled: Boolean(acmRes.data?.acm),
        acmStatus: acmRes.data?.status || "automatic-herokuapp",
        github: {
          repo: req.hostedApp.githubRepo || "",
          branch: req.hostedApp.githubBranch || "main",
          connected: Boolean(req.hostedApp.githubRepo),
          hasToken: Boolean(req.hostedApp.githubToken)
        }
      }
    });
  })
);

app.post(
  "/api/apps/:appName/restart",
  requireAuth,
  sameOrigin,
  ownedApp,
  asyncHandler(async (req, res) => {
    await heroku.delete(`/apps/${encodeURIComponent(req.hostedApp.herokuAppName)}/dynos`);
    await audit(req, "RESTART_DYNOS", req.hostedApp.herokuAppName);
    res.json({ success: true, message: "All dynos restarted." });
  })
);

// Heroku DNS / Domains: list DNS targets (CNAME) & add custom domain
app.get(
  "/api/apps/:appName/domains",
  requireAuth,
  ownedApp,
  asyncHandler(async (req, res) => {
    const { data } = await heroku.get(`/apps/${encodeURIComponent(req.hostedApp.herokuAppName)}/domains`);
    res.json({
      success: true,
      domains: Array.isArray(data)
        ? data.map((d) => ({
            id: d.id,
            hostname: d.hostname,
            kind: d.kind,
            cname: d.cname || `${req.hostedApp.herokuAppName}.herokuapp.com`,
            status: d.status || "active"
          }))
        : []
    });
  })
);

app.post(
  "/api/apps/:appName/domains",
  requireAuth,
  sameOrigin,
  ownedApp,
  asyncHandler(async (req, res) => {
    const hostname = String(req.body.hostname || "").trim().toLowerCase();
    if (!/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/.test(hostname)) {
      return res.status(400).json({ success: false, message: "Enter a valid domain (e.g., bot.example.com)." });
    }
    const { data } = await heroku.post(`/apps/${encodeURIComponent(req.hostedApp.herokuAppName)}/domains`, {
      hostname,
      sni_endpoint: null
    });
    await audit(req, "ADD_DOMAIN", req.hostedApp.herokuAppName, `${hostname} -> ${data.cname}`);
    res.status(201).json({
      success: true,
      domain: {
        id: data.id,
        hostname: data.hostname,
        cname: data.cname
      }
    });
  })
);

// GitHub Connect & Deploy
app.post(
  "/api/apps/:appName/github",
  requireAuth,
  sameOrigin,
  ownedApp,
  asyncHandler(async (req, res) => {
    const repo = String(req.body.repo || "").trim().replace(/^https?:\/\/github\.com\//i, "").replace(/\.git$/i, "");
    const branch = String(req.body.branch || "main").trim() || "main";
    const token = req.body.token !== undefined ? String(req.body.token).trim() : req.hostedApp.githubToken;

    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo)) {
      return res.status(400).json({ success: false, message: "Enter GitHub repo as owner/repo (e.g., sasiya/my-bot)." });
    }

    req.hostedApp.githubRepo = repo;
    req.hostedApp.githubBranch = branch;
    if (req.body.token !== undefined) req.hostedApp.githubToken = token;
    await req.hostedApp.save();
    await audit(req, "CONNECT_GITHUB", req.hostedApp.herokuAppName, `${repo}#${branch}`);

    res.json({
      success: true,
      github: { repo, branch, connected: true, hasToken: Boolean(req.hostedApp.githubToken) }
    });
  })
);

app.post(
  "/api/apps/:appName/github/deploy",
  requireAuth,
  sameOrigin,
  ownedApp,
  asyncHandler(async (req, res) => {
    const repo = req.hostedApp.githubRepo;
    const branch = req.hostedApp.githubBranch || "main";
    const token = req.hostedApp.githubToken;
    if (!repo) {
      return res.status(400).json({ success: false, message: "Connect a GitHub repository first." });
    }

    const tarballUrl = `https://codeload.github.com/${repo}/tar.gz/refs/heads/${encodeURIComponent(branch)}`;
    const headers = token ? { Authorization: `Bearer ${token}`, Accept: "application/vnd.github+json" } : {};
    const ghRes = await fetch(tarballUrl, { headers, signal: AbortSignal.timeout(60000) });
    if (!ghRes.ok) {
      throw new Error(`Failed to fetch GitHub repo (${ghRes.status}). Check repo name, branch, or token.`);
    }

    const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), "sasiya-gh-"));
    try {
      const tgzPath = path.join(tempDir, "repo.tgz");
      const extractDir = path.join(tempDir, "extracted");
      await fs.mkdir(extractDir);
      await fs.writeFile(tgzPath, Buffer.from(await ghRes.arrayBuffer()));
      await tarExtract({ file: tgzPath, cwd: extractDir, strip: 1 });

      const build = await deploySourceDirectoryToHeroku(req.hostedApp.herokuAppName, extractDir, req);
      res.status(202).json({
        success: true,
        message: `GitHub (${repo}@${branch}) build started on Heroku.`,
        buildId: build.id,
        status: build.status
      });
    } finally {
      await fs.rm(tempDir, { recursive: true, force: true }).catch(() => {});
    }
  })
);

// ENV Config Vars
app.get(
  "/api/apps/:appName/config-vars",
  requireAuth,
  ownedApp,
  asyncHandler(async (req, res) => {
    const { data } = await heroku.get(`/apps/${encodeURIComponent(req.hostedApp.herokuAppName)}/config-vars`);
    res.json({ success: true, configVars: data || {} });
  })
);

app.patch(
  "/api/apps/:appName/config-vars",
  requireAuth,
  sameOrigin,
  ownedApp,
  asyncHandler(async (req, res) => {
    const vars = req.body?.configVars;
    if (!vars || typeof vars !== "object" || Array.isArray(vars)) {
      return res.status(400).json({ success: false, message: "configVars object is required." });
    }
    const clean = {};
    for (const [k, v] of Object.entries(vars)) {
      const key = String(k || "").trim();
      if (/^[A-Z0-9_]+$/i.test(key)) clean[key] = v === null ? null : String(v);
    }
    const { data } = await heroku.patch(`/apps/${encodeURIComponent(req.hostedApp.herokuAppName)}/config-vars`, clean);
    await audit(req, "UPDATE_CONFIG_VARS", req.hostedApp.herokuAppName, Object.keys(clean).join(","));
    res.json({ success: true, configVars: data || {} });
  })
);

// SSL Endpoints (SNI SSL)
app.get(
  "/api/apps/:appName/ssl",
  requireAuth,
  ownedApp,
  asyncHandler(async (req, res) => {
    const { data } = await heroku.get(`/apps/${encodeURIComponent(req.hostedApp.herokuAppName)}/sni-endpoints`);
    res.json({
      success: true,
      endpoints: Array.isArray(data)
        ? data.map((ep) => ({
            id: ep.id,
            name: ep.name,
            cname: ep.cname,
            domains: ep.domains || [],
            expiresAt: ep.ssl_cert?.expires_at || null
          }))
        : []
    });
  })
);

app.post(
  "/api/apps/:appName/ssl",
  requireAuth,
  sameOrigin,
  ownedApp,
  asyncHandler(async (req, res) => {
    const certificateChain = String(req.body.certificateChain || "").trim();
    const privateKey = String(req.body.privateKey || "").trim();
    if (!certificateChain || !privateKey) {
      return res.status(400).json({ success: false, message: "Both certificateChain and privateKey are required." });
    }
    const { data } = await heroku.post(`/apps/${encodeURIComponent(req.hostedApp.herokuAppName)}/sni-endpoints`, {
      certificate_chain: certificateChain,
      private_key: privateKey
    });
    await audit(req, "ADD_SSL_CERT", req.hostedApp.herokuAppName, data.cname || data.id);
    res.status(201).json({ success: true, endpoint: { id: data.id, cname: data.cname, expiresAt: data.ssl_cert?.expires_at || null } });
  })
);

// Runtime Logs
app.get(
  "/api/apps/:appName/logs",
  requireAuth,
  ownedApp,
  asyncHandler(async (req, res) => {
    const lines = Math.min(Math.max(Number(req.query.lines || 150), 10), 200);
    const { data } = await heroku.post(`/apps/${encodeURIComponent(req.hostedApp.herokuAppName)}/log-sessions`, {
      lines,
      tail: false
    });
    const logUrl = new URL(data.logplex_url);
    if (logUrl.protocol !== "https:" || !logUrl.hostname.endsWith("heroku.com")) {
      return res.status(502).json({ success: false, message: "Unexpected Heroku log URL." });
    }
    const response = await fetch(logUrl, { signal: AbortSignal.timeout(20000) });
    if (!response.ok) throw new Error(`Log stream returned ${response.status}`);
    const rawText = (await response.text()).slice(-100000);
    const entries = formatLogLines(rawText);
    res.json({
      success: true,
      entries,
      logs: entries.map((e) => `[${e.source}] ${e.timestamp ? e.timestamp + " " : ""}${e.message}`).join("\n")
    });
  })
);

// Deploy ZIP
app.post(
  "/api/apps/:appName/deploy",
  requireAuth,
  sameOrigin,
  ownedApp,
  upload.single("file"),
  asyncHandler(async (req, res) => {
    let tempDir;
    try {
      if (!req.file) return res.status(400).json({ success: false, message: "Choose a ZIP file." });
      if (!req.file.originalname.toLowerCase().endsWith(".zip")) {
        return res.status(400).json({ success: false, message: "Only .zip files are accepted." });
      }
      const directory = await unzipper.Open.buffer(req.file.buffer);
      if (directory.files.length > 2000) return res.status(400).json({ success: false, message: "ZIP contains too many files." });

      let totalSize = 0;
      const resolvedRoot = path.resolve(os.tmpdir());
      for (const entry of directory.files) {
        if (entry.type === "SymbolicLink") return res.status(400).json({ success: false, message: "Symlinks not allowed." });
        const p = entry.path.replace(/\\/g, "/");
        if (p.startsWith("/") || p.split("/").some((part) => part === "..") || p.includes("\0")) {
          return res.status(400).json({ success: false, message: "Unsafe ZIP path detected." });
        }
        const checkPath = path.resolve(resolvedRoot, p);
        if (!checkPath.startsWith(resolvedRoot + path.sep) && checkPath !== resolvedRoot) {
          return res.status(400).json({ success: false, message: "ZIP path traversal blocked." });
        }
        totalSize += Number(entry.uncompressedSize || 0);
        if (totalSize > 200 * 1024 * 1024) return res.status(400).json({ success: false, message: "ZIP too large (200 MB max)." });
      }

      if (!directory.files.some((f) => f.path === "package.json" && f.type === "File")) {
        return res.status(400).json({ success: false, message: "ZIP must contain package.json in its root." });
      }

      tempDir = await fs.mkdtemp(path.join(os.tmpdir(), "sasiya-deploy-"));
      const extractDir = path.join(tempDir, "source");
      await fs.mkdir(extractDir);
      await directory.extract({ path: extractDir, concurrency: 5 });

      const build = await deploySourceDirectoryToHeroku(req.hostedApp.herokuAppName, extractDir, req);
      res.status(202).json({
        success: true,
        message: "Build started on Heroku.",
        buildId: build.id,
        status: build.status,
        outputUrl: build.output_stream_url || null
      });
    } catch (error) {
      sendError(res, error);
    } finally {
      if (tempDir) await fs.rm(tempDir, { recursive: true, force: true }).catch(() => {});
    }
  })
);

app.get(
  "/api/apps/:appName/builds/:buildId",
  requireAuth,
  ownedApp,
  asyncHandler(async (req, res) => {
    const { data } = await heroku.get(
      `/apps/${encodeURIComponent(req.hostedApp.herokuAppName)}/builds/${encodeURIComponent(req.params.buildId)}`
    );
    let output = "";
    if (data.output_stream_url) {
      const u = new URL(data.output_stream_url);
      if (u.protocol === "https:" && u.hostname.endsWith("heroku.com")) {
        const r = await fetch(u, { signal: AbortSignal.timeout(15000) });
        if (r.ok) output = (await r.text()).slice(-60000);
      }
    }
    res.json({ success: true, status: data.status, output });
  })
);

app.get(
  "/api/admin/audit",
  requireAuth,
  requireAdmin,
  asyncHandler(async (_req, res) => {
    const logs = await Audit.find().sort({ createdAt: -1 }).limit(100).lean();
    res.json({ success: true, logs });
  })
);

app.use((error, _req, res, _next) => {
  if (error instanceof multer.MulterError) {
    return res.status(400).json({
      success: false,
      message: error.code === "LIMIT_FILE_SIZE" ? `ZIP exceeds ${MAX_UPLOAD_MB} MB.` : error.message
    });
  }
  console.error(error);
  res.status(500).json({ success: false, message: "Internal server error." });
});

await mongoose.connect(process.env.MONGODB_URI);
console.log("MongoDB connected.");

app.listen(PORT, "0.0.0.0", () => console.log(`SASIYA HOST V2 listening on ${PORT}`));
