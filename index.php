import "dotenv/config";
import express from "express";
import mongoose from "mongoose";
import session from "express-session";
import MongoStore from "connect-mongo";
import bcrypt from "bcryptjs";
import axios from "axios";
import helmet from "helmet";
import crypto from "node:crypto";
import rateLimit from "express-rate-limit";
import { c as tarCreate, x as tarExtract } from "tar";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const app = express();
const PORT = Number(process.env.PORT || 3000);
const ROOT = path.dirname(fileURLToPath(import.meta.url));
const SESSION_SECRET = process.env.SESSION_SECRET || "";

// GitHub OAuth & App URL
const GITHUB_CLIENT_ID = "Ov23li9thdgq9rpiRGkj";
const GITHUB_CLIENT_SECRET = process.env.GITHUB_CLIENT_SECRET || "fc2b368c703a481b917c6bb22e27c463178b3db7";
const APP_BASE_URL = "https://my-2-4e3500679bf4.herokuapp.com";

if (!process.env.MONGODB_URI || !process.env.HEROKU_API_KEY || SESSION_SECRET.length < 32) {
  console.error("Missing MONGODB_URI / HEROKU_API_KEY or SESSION_SECRET is shorter than 32 characters.");
  process.exit(1);
}

app.set("trust proxy", 1);
app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "25mb" }));
app.use(express.urlencoded({ extended: false, limit: "25mb" }));

const UserSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true, lowercase: true, trim: true },
  passwordHash: { type: String, required: true },
  role: { type: String, enum: ["admin", "customer", "user"], default: "customer" },
  appLimit: { type: Number, default: 1, min: 0, max: 100 },
  active: { type: Boolean, default: true },
  githubId: { type: String, default: "" },
  githubUsername: { type: String, default: "" },
  githubAvatar: { type: String, default: "" },
  githubAccessToken: { type: String, default: "" },
  githubConnectedAt: Date,
  createdAt: { type: Date, default: Date.now }
});

const HostedAppSchema = new mongoose.Schema({
  herokuAppId: { type: String, required: true },
  herokuAppName: { type: String, required: true, unique: true, lowercase: true },
  owner: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
  assignedEmail: { type: String, required: true, lowercase: true },
  githubRepo: { type: String, default: "" },
  githubBranch: { type: String, default: "main" },
  autoDeploy: { type: Boolean, default: false },
  lastCommitSha: { type: String, default: "" },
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

function getBaseUrl() {
  return APP_BASE_URL.replace(/\/+$/, "");
}

function ghAuthHeaders(token = "") {
  const h = {
    Accept: "application/vnd.github+json",
    "User-Agent": "Sasiya-Host-V2"
  };
  if (token) h.Authorization = `Bearer ${token}`;
  return h;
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

async function removeHeavyDirs(rootDir) {
  const entries = await fs.readdir(rootDir, { withFileTypes: true }).catch(() => []);
  for (const entry of entries) {
    if (entry.isDirectory() && (entry.name === "node_modules" || entry.name === ".git")) {
      await fs.rm(path.join(rootDir, entry.name), { recursive: true, force: true }).catch(() => {});
    }
  }
}

async function uploadFilesToGithubRepo({ token, repoFull, branch, files }) {
  if (!token) throw new Error("Connect your GitHub account first.");
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repoFull)) {
    throw new Error("Invalid repository name.");
  }
  if (!Array.isArray(files) || !files.length) {
    throw new Error("Select at least one file to upload.");
  }

  const targetBranch = branch || "main";
  const results = [];

  for (const file of files) {
    const cleanPath = String(file.path || "")
      .replace(/^\/+/, "")
      .replace(/\.\./g, "")
      .trim();
    if (!cleanPath) continue;

    let sha;
    const getUrl = `https://api.github.com/repos/${repoFull}/contents/${encodeURIComponent(cleanPath)}?ref=${encodeURIComponent(targetBranch)}`;
    const existingRes = await fetch(getUrl, {
      headers: ghAuthHeaders(token),
      signal: AbortSignal.timeout(15000)
    });
    if (existingRes.ok) {
      const existingData = await existingRes.json();
      if (existingData?.sha) sha = existingData.sha;
    }

    const base64Content = Buffer.from(String(file.contentBase64 || ""), "base64").toString("base64");
    const putBody = {
      message: `Upload ${cleanPath} via SASIYA HOST V2`,
      content: base64Content,
      branch: targetBranch
    };
    if (sha) putBody.sha = sha;

    const putRes = await fetch(
      `https://api.github.com/repos/${repoFull}/contents/${encodeURIComponent(cleanPath)}`,
      {
        method: "PUT",
        headers: {
          ...ghAuthHeaders(token),
          "Content-Type": "application/json"
        },
        body: JSON.stringify(putBody),
        signal: AbortSignal.timeout(20000)
      }
    );

    if (!putRes.ok) {
      const errText = await putRes.text().catch(() => "");
      throw new Error(`Failed to upload ${cleanPath} (${putRes.status}): ${errText.slice(0, 200)}`);
    }
    results.push(cleanPath);
  }

  if (!results.length) throw new Error("No valid files to upload.");
  return results;
}

async function uploadSourceTarballToHeroku(putUrlString, archiveBuffer) {
  const putUrl = new URL(putUrlString);
  if (putUrl.protocol !== "https:") {
    throw new Error("Heroku returned an invalid source upload URL.");
  }

  try {
    await axios.put(putUrl.toString(), archiveBuffer, {
      maxBodyLength: Infinity,
      maxContentLength: Infinity,
      timeout: 120000,
      headers: {
        "Content-Length": archiveBuffer.length,
        "Content-Type": ""
      },
      transformRequest: [(data) => data]
    });
  } catch (err) {
    const status = err.response?.status || err.status || 403;
    const rawDetail =
      typeof err.response?.data === "string"
        ? err.response.data.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim().slice(0, 220)
        : err.message || "";
    throw new Error(`Source upload failed (${status})${rawDetail ? `: ${rawDetail}` : "."}`);
  }
}

async function deployGithubRepoToHeroku(hostedAppRecord, token = "", actorEmail = "system") {
  const repoFull = hostedAppRecord.githubRepo;
  const branch = hostedAppRecord.githubBranch || "main";
  if (!repoFull) throw new Error("Select a GitHub repository first.");

  let latestSha = "";
  try {
    const branchRes = await fetch(
      `https://api.github.com/repos/${repoFull}/branches/${encodeURIComponent(branch)}`,
      { headers: ghAuthHeaders(token), signal: AbortSignal.timeout(15000) }
    );
    if (branchRes.ok) {
      const branchJson = await branchRes.json();
      latestSha = branchJson.commit?.sha || "";
    }
  } catch (_) {}

  const tarballUrl = `https://codeload.github.com/${repoFull}/tar.gz/refs/heads/${encodeURIComponent(branch)}`;
  const ghRes = await fetch(tarballUrl, { headers: ghAuthHeaders(token), signal: AbortSignal.timeout(60000) });
  if (!ghRes.ok) {
    throw new Error(`Failed to fetch GitHub repository (${ghRes.status}). Check repo/branch or reconnect GitHub.`);
  }

  const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), "sasiya-gh-"));
  try {
    const tgzPath = path.join(tempDir, "repo.tgz");
    const extractDir = path.join(tempDir, "extracted");
    const archivePath = path.join(tempDir, "source.tgz");
    await fs.mkdir(extractDir);

    const rawBytes = Buffer.from(await ghRes.arrayBuffer());
    if (rawBytes.length < 16) {
      throw new Error("Downloaded GitHub archive is empty or invalid.");
    }
    await fs.writeFile(tgzPath, rawBytes);

    await tarExtract({
      file: tgzPath,
      cwd: extractDir,
      strip: 1
    });

    await removeHeavyDirs(extractDir);

    const pkgPath = path.join(extractDir, "package.json");
    let packageJson;
    try {
      packageJson = JSON.parse(await fs.readFile(pkgPath, "utf8"));
    } catch {
      throw new Error("package.json not found in selected repository. Upload package.json with a start script first.");
    }
    if (!packageJson.scripts?.start) {
      throw new Error("package.json must define a start script.");
    }

    const entriesToPack = await fs.readdir(extractDir);
    if (!entriesToPack.length) {
      throw new Error("Extracted repository folder is empty.");
    }

    await tarCreate(
      {
        gzip: true,
        file: archivePath,
        cwd: extractDir
      },
      entriesToPack
    );

    const archiveBuffer = await fs.readFile(archivePath);
    if (!archiveBuffer.length) {
      throw new Error("Failed to build deployment archive.");
    }

    const appName = hostedAppRecord.herokuAppName;
    const source = await heroku.post(`/apps/${encodeURIComponent(appName)}/sources`);
    await uploadSourceTarballToHeroku(source.data.source_blob.put_url, archiveBuffer);

    const build = await heroku.post(`/apps/${encodeURIComponent(appName)}/builds`, {
      source_blob: { url: source.data.source_blob.get_url }
    });

    hostedAppRecord.lastDeployAt = new Date();
    if (latestSha) hostedAppRecord.lastCommitSha = latestSha;
    await hostedAppRecord.save();

    await Audit.create({
      actorEmail,
      action: "GITHUB_DEPLOY",
      target: appName,
      detail: `${repoFull}@${branch} build=${build.data.id}`
    }).catch(() => {});

    return build.data;
  } finally {
    await fs.rm(tempDir, { recursive: true, force: true }).catch(() => {});
  }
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

app.get("/", (_req, res) => res.sendFile(path.join(ROOT, "index.html")));
app.get("/favicon.ico", (_req, res) => res.status(204).end());
app.get("/api/health", (_req, res) => res.json({ success: true, service: "SASIYA HOST V2" }));

/* ---------- GITHUB OAUTH LOGIN (PUBLIC) ---------- */
app.get("/api/auth/github", (req, res) => {
  if (!GITHUB_CLIENT_ID || !GITHUB_CLIENT_SECRET) {
    return res.status(500).send("Missing GitHub OAuth credentials.");
  }
  const state = crypto.randomBytes(20).toString("hex");
  req.session.ghLoginState = state;

  const redirectUri = `${getBaseUrl()}/api/auth/github/callback`;
  const params = new URLSearchParams({
    client_id: GITHUB_CLIENT_ID,
    redirect_uri: redirectUri,
    scope: "repo read:user user:email",
    state
  });
  res.redirect(`https://github.com/login/oauth/authorize?${params.toString()}`);
});

app.get(
  "/api/auth/github/callback",
  asyncHandler(async (req, res) => {
    const { code, state } = req.query;
    const expectedState = req.session.ghLoginState;
    delete req.session.ghLoginState;

    if (!code || !state || state !== expectedState) {
      return res.redirect("/?login_error=invalid_state");
    }

    const tokenRes = await fetch("https://github.com/login/oauth/access_token", {
      method: "POST",
      headers: { Accept: "application/json", "Content-Type": "application/json" },
      body: JSON.stringify({
        client_id: GITHUB_CLIENT_ID,
        client_secret: GITHUB_CLIENT_SECRET,
        code: String(code)
      }),
      signal: AbortSignal.timeout(15000)
    });
    const tokenData = await tokenRes.json();
    const accessToken = tokenData.access_token;
    if (!accessToken) {
      return res.redirect("/?login_error=token_failed");
    }

    const ghUserRes = await fetch("https://api.github.com/user", {
      headers: ghAuthHeaders(accessToken),
      signal: AbortSignal.timeout(15000)
    });
    if (!ghUserRes.ok) {
      return res.redirect("/?login_error=profile_failed");
    }
    const ghUser = await ghUserRes.json();

    let email = String(ghUser.email || "").trim().toLowerCase();
    if (!validEmail(email)) {
      const emailsRes = await fetch("https://api.github.com/user/emails", {
        headers: ghAuthHeaders(accessToken),
        signal: AbortSignal.timeout(15000)
      });
      if (emailsRes.ok) {
        const emails = await emailsRes.json();
        const primary = Array.isArray(emails)
          ? emails.find((e) => e.primary && e.verified) || emails.find((e) => e.verified) || emails[0]
          : null;
        if (primary?.email) email = String(primary.email).trim().toLowerCase();
      }
    }
    if (!validEmail(email) && ghUser.login) {
      email = `${String(ghUser.login).toLowerCase()}@users.noreply.github.com`;
    }
    if (!validEmail(email)) {
      return res.redirect("/?login_error=no_email");
    }

    const adminEmail = String(process.env.ADMIN_EMAIL || "").trim().toLowerCase();
    const targetRole = adminEmail && email === adminEmail ? "admin" : "customer";
    const ghId = String(ghUser.id || "");

    let user = await User.findOne({ $or: [{ email }, ...(ghId ? [{ githubId: ghId }] : [])] });
    if (!user) {
      const randomPassHash = await bcrypt.hash(crypto.randomBytes(24).toString("hex"), 10);
      user = await User.create({
        email,
        passwordHash: randomPassHash,
        role: targetRole,
        appLimit: targetRole === "admin" ? 100 : 1,
        active: true,
        githubId: ghId,
        githubUsername: ghUser.login || "",
        githubAvatar: ghUser.avatar_url || "",
        githubAccessToken: accessToken,
        githubConnectedAt: new Date()
      });
    } else {
      if (!user.active) {
        return res.redirect("/?login_error=disabled");
      }
      if (user.role === "user") user.role = "customer";
      if (targetRole === "admin") user.role = "admin";
      if (ghId) user.githubId = ghId;
      user.githubUsername = ghUser.login || user.githubUsername;
      user.githubAvatar = ghUser.avatar_url || user.githubAvatar;
      user.githubAccessToken = accessToken;
      user.githubConnectedAt = new Date();
      await user.save();
    }

    await Audit.create({
      actorEmail: user.email,
      action: "GITHUB_LOGIN",
      target: ghUser.login || user.email
    }).catch(() => {});

    req.session.regenerate((err) => {
      if (err) return res.redirect("/?login_error=session");
      req.session.user = { id: String(user._id), email: user.email, role: user.role };
      req.session.save((saveErr) => {
        if (saveErr) return res.redirect("/?login_error=session");
        res.redirect("/?gh_logged_in=1");
      });
    });
  })
);

/* ---------- EMAIL + PASSWORD LOGIN (STABLE) ---------- */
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
    const isAdminEmail = Boolean(adminEmail && email === adminEmail);

    let user = await User.findOne({ email });
    if (!user) {
      const passwordHash = await bcrypt.hash(password, 10);
      user = await User.create({
        email,
        passwordHash,
        role: isAdminEmail ? "admin" : "customer",
        appLimit: isAdminEmail ? 100 : 1,
        active: true
      });
    } else {
      if (!user.active) {
        return res.status(403).json({ success: false, message: "Account disabled by admin." });
      }
      const validPass = await bcrypt.compare(password, user.passwordHash);
      if (!validPass) {
        return res.status(401).json({ success: false, message: "Incorrect password. Or sign in with GitHub." });
      }
      if (user.role === "user") user.role = "customer";
      if (isAdminEmail) user.role = "admin";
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
    const user = await User.findById(req.session.user.id).select("email role appLimit active githubUsername githubAvatar githubAccessToken");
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
        remainingSlots: Math.max(0, user.appLimit - apps.length),
        githubConnected: Boolean(user.githubAccessToken),
        githubUsername: user.githubUsername || "",
        githubAvatar: user.githubAvatar || ""
      },
      apps: apps.map((a) => ({
        appName: a.herokuAppName,
        assignedEmail: a.assignedEmail,
        githubRepo: a.githubRepo || "",
        autoDeploy: Boolean(a.autoDeploy),
        createdAt: a.createdAt,
        lastDeployAt: a.lastDeployAt
      }))
    });
  })
);

/* ---------- IN-APP GITHUB CONNECT / RECONNECT ---------- */
app.get("/api/github/connect", requireAuth, (req, res) => {
  if (!GITHUB_CLIENT_ID || !GITHUB_CLIENT_SECRET) {
    return res.status(500).send("Missing GitHub OAuth credentials.");
  }
  const state = crypto.randomBytes(20).toString("hex");
  const returnApp = validAppName(String(req.query.app || "")) ? String(req.query.app) : "";
  req.session.ghOauthState = state;
  req.session.ghReturnApp = returnApp;

  const redirectUri = `${getBaseUrl()}/api/github/callback`;
  const params = new URLSearchParams({
    client_id: GITHUB_CLIENT_ID,
    redirect_uri: redirectUri,
    scope: "repo read:user user:email",
    state
  });
  res.redirect(`https://github.com/login/oauth/authorize?${params.toString()}`);
});

app.get(
  "/api/github/callback",
  requireAuth,
  asyncHandler(async (req, res) => {
    const { code, state } = req.query;
    const expectedState = req.session.ghOauthState;
    const returnApp = req.session.ghReturnApp || "";
    delete req.session.ghOauthState;
    delete req.session.ghReturnApp;

    if (!code || !state || state !== expectedState) {
      return res.redirect(`/?gh_error=invalid_state`);
    }

    const tokenRes = await fetch("https://github.com/login/oauth/access_token", {
      method: "POST",
      headers: { Accept: "application/json", "Content-Type": "application/json" },
      body: JSON.stringify({
        client_id: GITHUB_CLIENT_ID,
        client_secret: GITHUB_CLIENT_SECRET,
        code: String(code)
      }),
      signal: AbortSignal.timeout(15000)
    });
    const tokenData = await tokenRes.json();
    const accessToken = tokenData.access_token;
    if (!accessToken) {
      return res.redirect(`/?gh_error=token_failed`);
    }

    const ghUserRes = await fetch("https://api.github.com/user", {
      headers: ghAuthHeaders(accessToken),
      signal: AbortSignal.timeout(15000)
    });
    const ghUser = ghUserRes.ok ? await ghUserRes.json() : {};

    await User.findByIdAndUpdate(req.session.user.id, {
      githubId: String(ghUser.id || ""),
      githubAccessToken: accessToken,
      githubUsername: ghUser.login || "",
      githubAvatar: ghUser.avatar_url || "",
      githubConnectedAt: new Date()
    });

    await audit(req, "GITHUB_OAUTH_CONNECTED", ghUser.login || "github");
    const targetQuery = returnApp ? `?gh_connected=1&app=${encodeURIComponent(returnApp)}` : `?gh_connected=1`;
    res.redirect(`/${targetQuery}`);
  })
);

app.post(
  "/api/github/disconnect",
  requireAuth,
  sameOrigin,
  asyncHandler(async (req, res) => {
    await User.findByIdAndUpdate(req.session.user.id, {
      githubAccessToken: "",
      githubUsername: "",
      githubAvatar: ""
    });
    await audit(req, "GITHUB_DISCONNECTED", req.session.user.email);
    res.json({ success: true });
  })
);

app.get(
  "/api/github/repos",
  requireAuth,
  asyncHandler(async (req, res) => {
    const user = await User.findById(req.session.user.id).select("githubAccessToken githubUsername");
    if (!user?.githubAccessToken) {
      return res.status(400).json({ success: false, message: "Click Connect GitHub first." });
    }
    const ghRes = await fetch("https://api.github.com/user/repos?per_page=100&sort=updated&affiliation=owner,collaborator,organization_member", {
      headers: ghAuthHeaders(user.githubAccessToken),
      signal: AbortSignal.timeout(20000)
    });
    if (!ghRes.ok) {
      return res.status(ghRes.status).json({ success: false, message: "Could not fetch repositories from GitHub." });
    }
    const repos = await ghRes.json();
    res.json({
      success: true,
      username: user.githubUsername || "",
      repos: Array.isArray(repos)
        ? repos.map((r) => ({
            id: r.id,
            name: r.name,
            full_name: r.full_name,
            default_branch: r.default_branch || "main",
            private: Boolean(r.private),
            updated_at: r.updated_at
          }))
        : []
    });
  })
);

app.post(
  "/api/apps/:appName/github/upload",
  requireAuth,
  sameOrigin,
  ownedApp,
  asyncHandler(async (req, res) => {
    const repo = String(req.body.repo || req.hostedApp.githubRepo || "").trim();
    const branch = String(req.body.branch || req.hostedApp.githubBranch || "main").trim() || "main";
    const deployAfter = Boolean(req.body.deployAfter);
    const files = req.body.files;

    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo)) {
      return res.status(400).json({ success: false, message: "Select a repository first." });
    }

    const ownerUser = await User.findById(req.hostedApp.owner).select("githubAccessToken");
    const uploaded = await uploadFilesToGithubRepo({
      token: ownerUser?.githubAccessToken || "",
      repoFull: repo,
      branch,
      files
    });

    req.hostedApp.githubRepo = repo;
    req.hostedApp.githubBranch = branch;
    await req.hostedApp.save();
    await audit(req, "UPLOAD_GITHUB_FILES", req.hostedApp.herokuAppName, `${repo}#${branch} (${uploaded.length} files)`);

    let build = null;
    if (deployAfter) {
      build = await deployGithubRepoToHeroku(req.hostedApp, ownerUser?.githubAccessToken || "", req.session?.user?.email);
    }

    res.json({
      success: true,
      uploadedCount: uploaded.length,
      files: uploaded,
      deployed: Boolean(build),
      buildId: build?.id || null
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
    const users = await User.find({ role: { $ne: "admin" } }).select("email role appLimit active githubUsername createdAt").sort({ createdAt: -1 }).lean();
    const counts = await HostedApp.aggregate([{ $group: { _id: "$owner", count: { $sum: 1 } } }]);
    const countMap = new Map(counts.map((x) => [String(x._id), x.count]));
    res.json({
      success: true,
      users: users.map((u) => ({
        id: String(u._id),
        email: u.email,
        githubUsername: u.githubUsername || "",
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
        githubRepo: a.githubRepo || "",
        autoDeploy: Boolean(a.autoDeploy),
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

app.get(
  "/api/apps/:appName",
  requireAuth,
  ownedApp,
  asyncHandler(async (req, res) => {
    const appEncoded = encodeURIComponent(req.hostedApp.herokuAppName);
    const [appRes, formationRes, dynosRes, acmRes, ownerUser] = await Promise.all([
      heroku.get(`/apps/${appEncoded}`),
      heroku.get(`/apps/${appEncoded}/formation`).catch(() => ({ data: [] })),
      heroku.get(`/apps/${appEncoded}/dynos`).catch(() => ({ data: [] })),
      heroku.get(`/apps/${appEncoded}/acm`).catch(() => ({ data: null })),
      User.findById(req.hostedApp.owner).select("githubAccessToken githubUsername githubAvatar")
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
          connected: Boolean(ownerUser?.githubAccessToken),
          username: ownerUser?.githubUsername || "",
          avatar: ownerUser?.githubAvatar || "",
          repo: req.hostedApp.githubRepo || "",
          branch: req.hostedApp.githubBranch || "main",
          autoDeploy: Boolean(req.hostedApp.autoDeploy)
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

app.post(
  "/api/apps/:appName/github/select",
  requireAuth,
  sameOrigin,
  ownedApp,
  asyncHandler(async (req, res) => {
    const repo = String(req.body.repo || "").trim();
    const branch = String(req.body.branch || "main").trim() || "main";
    const autoDeploy = Boolean(req.body.autoDeploy);

    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo)) {
      return res.status(400).json({ success: false, message: "Select a repository first." });
    }

    req.hostedApp.githubRepo = repo;
    req.hostedApp.githubBranch = branch;
    req.hostedApp.autoDeploy = autoDeploy;
    await req.hostedApp.save();
    await audit(req, "SELECT_GITHUB_REPO", req.hostedApp.herokuAppName, `${repo}#${branch} autoDeploy=${autoDeploy}`);

    res.json({ success: true, github: { repo, branch, autoDeploy } });
  })
);

app.post(
  "/api/apps/:appName/github/deploy",
  requireAuth,
  sameOrigin,
  ownedApp,
  asyncHandler(async (req, res) => {
    if (req.body?.repo) req.hostedApp.githubRepo = String(req.body.repo).trim();
    if (req.body?.branch) req.hostedApp.githubBranch = String(req.body.branch).trim() || "main";
    if (req.body?.autoDeploy !== undefined) req.hostedApp.autoDeploy = Boolean(req.body.autoDeploy);
    await req.hostedApp.save();

    const ownerUser = await User.findById(req.hostedApp.owner).select("githubAccessToken");
    const build = await deployGithubRepoToHeroku(req.hostedApp, ownerUser?.githubAccessToken || "", req.session?.user?.email);

    res.status(202).json({
      success: true,
      message: `Deployed ${req.hostedApp.githubRepo} (${req.hostedApp.githubBranch}) to Heroku.`,
      buildId: build.id,
      status: build.status
    });
  })
);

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
    res.status(201).json({ success: true, domain: { id: data.id, hostname: data.hostname, cname: data.cname } });
  })
);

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
  console.error(error);
  res.status(500).json({ success: false, message: "Internal server error." });
});

setInterval(async () => {
  try {
    const apps = await HostedApp.find({ autoDeploy: true, githubRepo: { $ne: "" } }).lean();
    for (const item of apps) {
      const ownerUser = await User.findById(item.owner).select("githubAccessToken").lean();
      const token = ownerUser?.githubAccessToken || "";
      const branch = item.githubBranch || "main";
      const r = await fetch(
        `https://api.github.com/repos/${item.githubRepo}/branches/${encodeURIComponent(branch)}`,
        { headers: ghAuthHeaders(token), signal: AbortSignal.timeout(12000) }
      );
      if (!r.ok) continue;
      const info = await r.json();
      const headSha = info.commit?.sha || "";
      if (headSha && headSha !== item.lastCommitSha) {
        const doc = await HostedApp.findById(item._id);
        if (doc) await deployGithubRepoToHeroku(doc, token, "auto-deploy");
      }
    }
  } catch (_) {}
}, 120000);

await mongoose.connect(process.env.MONGODB_URI);
console.log("MongoDB connected.");

app.listen(PORT, "0.0.0.0", () => console.log(`SASIYA HOST V2 listening on ${PORT}`));
