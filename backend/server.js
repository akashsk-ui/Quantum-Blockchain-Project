const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const crypto = require("crypto");


const app = express();
app.use(cors());
app.use(express.json());

const ENCRYPTION_KEY = crypto
  .createHash("sha256")
  .update(process.env.USER_DATA_SECRET || "change-this-secret-in-production")
  .digest();
const IV_LENGTH = 12;
const AUTH_TOKEN_SECRET = process.env.AUTH_TOKEN_SECRET || "change-this-auth-secret";
const DEMO_EMAIL = "ajithsaish345@gmail.com";
const DEMO_PASSWORD = "Ajith@123";

// ================= BLOCKCHAIN =================
let blockchain = [];

function generateHash(data) {
  return crypto.createHash("sha256")
    .update(JSON.stringify(data))
    .digest("hex");
}

function base64UrlEncode(value) {
  return Buffer.from(value)
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

function base64UrlDecode(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padLength = (4 - (normalized.length % 4)) % 4;
  return Buffer.from(normalized + "=".repeat(padLength), "base64").toString("utf8");
}

function signAuthToken(payload) {
  const header = { alg: "HS256", typ: "JWT" };
  const encodedHeader = base64UrlEncode(JSON.stringify(header));
  const encodedPayload = base64UrlEncode(JSON.stringify(payload));
  const body = `${encodedHeader}.${encodedPayload}`;
  const signature = crypto
    .createHmac("sha256", AUTH_TOKEN_SECRET)
    .update(body)
    .digest("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
  return `${body}.${signature}`;
}

function verifyAuthToken(token) {
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new Error("Invalid token format");
  }

  const [encodedHeader, encodedPayload, signature] = parts;
  const body = `${encodedHeader}.${encodedPayload}`;
  const expectedSignature = crypto
    .createHmac("sha256", AUTH_TOKEN_SECRET)
    .update(body)
    .digest("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");

  if (signature !== expectedSignature) {
    throw new Error("Invalid token signature");
  }

  const payload = JSON.parse(base64UrlDecode(encodedPayload));
  if (payload.exp && Date.now() > payload.exp) {
    throw new Error("Token expired");
  }

  return payload;
}

function encryptField(value) {
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv("aes-256-gcm", ENCRYPTION_KEY, iv);
  let encrypted = cipher.update(String(value), "utf8", "hex");
  encrypted += cipher.final("hex");
  const authTag = cipher.getAuthTag().toString("hex");
  return `${iv.toString("hex")}:${authTag}:${encrypted}`;
}

function decryptField(payload) {
  const [ivHex, authTagHex, encrypted] = payload.split(":");
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    ENCRYPTION_KEY,
    Buffer.from(ivHex, "hex")
  );
  decipher.setAuthTag(Buffer.from(authTagHex, "hex"));
  let decrypted = decipher.update(encrypted, "hex", "utf8");
  decrypted += decipher.final("utf8");
  return decrypted;
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return { salt, hash };
}

function verifyPassword(password, salt, hash) {
  const computedHash = crypto.scryptSync(password, salt, 64).toString("hex");
  return crypto.timingSafeEqual(Buffer.from(hash, "hex"), Buffer.from(computedHash, "hex"));
}

function createBlock(transactions, previousHash = "0") {
  const block = {
    index: blockchain.length + 1,
    timestamp: new Date().toISOString(),
    transactions,
    previousHash
  };

  block.hash = generateHash(block);
  return block;
}

// ================= SCHEMA =================
const transactionSchema = new mongoose.Schema({
  sender: String,
  receiver: String,
  amount: Number,
  hash: String,
  ecdsaSignature: String,
  dilithiumSignature: String,
  falconSignature: String,
  publicKey: String,
  validators: [String],
  approvals: Number,
  anomaly: String,
  latency: Number,
  blockIndex: Number,
  timestamp: { type: Date, default: Date.now }
});

const Transaction = mongoose.model("Transaction", transactionSchema);

const userSchema = new mongoose.Schema({
  fullNameEnc: { type: String, required: true },
  emailEnc: { type: String, required: true },
  emailHash: { type: String, required: true, unique: true },
  passwordSalt: { type: String, required: true },
  passwordHash: { type: String, required: true },
  createdAt: { type: Date, default: Date.now }
});

const User = mongoose.model("User", userSchema);

// ================= HELPERS =================
function generateDilithium(hash) {
  return {
    signature: crypto.createHash("sha256").update(hash + "dilithium").digest("hex"),
    publicKey: "mock-public-key"
  };
}

function generateFalcon(hash) {
  return crypto.createHash("sha256").update(hash + "falcon").digest("hex");
}

function getValidators() {
  return ["validator1", "validator2", "validator3"];
}

function detectRisk(amount) {
  if (amount > 10000) return "HIGH";
  if (amount > 5000) return "MEDIUM";
  return "LOW";
}

function authMiddleware(req, res, next) {
  try {
    const authHeader = req.headers.authorization || "";
    if (!authHeader.startsWith("Bearer ")) {
      return res.status(401).json({ error: "Missing authorization token" });
    }

    const token = authHeader.slice(7);
    const payload = verifyAuthToken(token);
    req.user = payload;
    next();
  } catch (error) {
    return res.status(401).json({ error: "Invalid or expired token" });
  }
}

// ================= API =================

app.post("/auth/register", async (req, res) => {
  try {
    const { fullName, email, password } = req.body;

    if (!fullName || !email || !password) {
      return res.status(400).json({ error: "All fields are required" });
    }

    if (password.length < 8) {
      return res.status(400).json({ error: "Password must be at least 8 characters" });
    }

    const normalizedEmail = String(email).trim().toLowerCase();
    const emailHash = crypto.createHash("sha256").update(normalizedEmail).digest("hex");
    const existingUser = await User.findOne({ emailHash });
    if (existingUser) {
      return res.status(409).json({ error: "User already exists" });
    }

    const { salt, hash } = hashPassword(password);

    const user = new User({
      fullNameEnc: encryptField(fullName),
      emailEnc: encryptField(normalizedEmail),
      emailHash,
      passwordSalt: salt,
      passwordHash: hash
    });

    await user.save();
    return res.status(201).json({ message: "Registration successful" });
  } catch (error) {
    return res.status(500).json({ error: error.message });
  }
});

app.post("/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: "Email and password are required" });
    }

    const normalizedEmail = String(email).trim().toLowerCase();
    if (normalizedEmail === DEMO_EMAIL && password === DEMO_PASSWORD) {
      const token = signAuthToken({
        sub: "demo-user",
        emailHash: crypto.createHash("sha256").update(normalizedEmail).digest("hex"),
        exp: Date.now() + 24 * 60 * 60 * 1000
      });

      return res.json({
        token,
        user: {
          id: "demo-user",
          email: normalizedEmail
        }
      });
    }

    const emailHash = crypto.createHash("sha256").update(normalizedEmail).digest("hex");
    const user = await User.findOne({ emailHash });

    if (!user || !verifyPassword(password, user.passwordSalt, user.passwordHash)) {
      return res.status(401).json({ error: "Invalid credentials" });
    }

    const token = signAuthToken({
      sub: user._id.toString(),
      emailHash,
      exp: Date.now() + 24 * 60 * 60 * 1000
    });

    return res.json({
      token,
      user: {
        id: user._id.toString(),
        email: normalizedEmail
      }
    });
  } catch (error) {
    return res.status(500).json({ error: error.message });
  }
});

app.get("/auth/me", authMiddleware, async (req, res) => {
  try {
    if (req.user.sub === "demo-user") {
      return res.json({
        id: "demo-user",
        email: DEMO_EMAIL,
        emailHash: crypto.createHash("sha256").update(DEMO_EMAIL).digest("hex"),
        createdAt: new Date(0)
      });
    }

    const user = await User.findById(req.user.sub).select("_id emailEnc emailHash createdAt");
    if (!user) {
      return res.status(404).json({ error: "User not found" });
    }
    return res.json({
      id: user._id.toString(),
      email: decryptField(user.emailEnc),
      emailHash: user.emailHash,
      createdAt: user.createdAt
    });
  } catch (error) {
    return res.status(500).json({ error: error.message });
  }
});

// 🔹 Create Transaction
app.post("/transaction", authMiddleware, async (req, res) => {
  try {
    console.log("📥 Transaction API HIT");

    const start = Date.now();

    let { sender, receiver, amount, hash, ecdsaSignature } = req.body;

    // fallback signature
    if (!ecdsaSignature || ecdsaSignature === "") {
      ecdsaSignature = "0xSIMULATED_SIGNATURE";
    }

    // generate hybrid crypto + validation
    const dilithium = generateDilithium(hash);
    const falcon = generateFalcon(hash);
    const validators = getValidators();
    const anomaly = detectRisk(amount);

    // create blockchain block
    const lastBlock = blockchain[blockchain.length - 1];
    const newBlock = createBlock(
      [{ sender, receiver, amount, hash }],
      lastBlock ? lastBlock.hash : "0"
    );

    blockchain.push(newBlock);

    const latency = Date.now() - start;

    // save to MongoDB
    const tx = new Transaction({
      sender,
      receiver,
      amount,
      hash,
      ecdsaSignature,
      dilithiumSignature: dilithium.signature,
      falconSignature: falcon,
      publicKey: dilithium.publicKey,
      validators,
      approvals: validators.length,
      anomaly,
      latency,
      blockIndex: newBlock.index
    });

    await tx.save();

    console.log("✅ Transaction Saved:", tx._id);

    res.json(tx);

  } catch (err) {
    console.error("Transaction Error:", err);
    res.status(500).json({ error: err.message });
  }
});

// 🔹 Get All Transactions
app.get("/transactions", authMiddleware, async (req, res) => {
  try {
    console.log("📤 GET /transactions HIT");

    if (mongoose.connection.readyState !== 1) {
      return res.status(500).json({ error: "DB not connected yet" });
    }

    const data = await Transaction.find().sort({ timestamp: -1 });

    res.json(data);

  } catch (err) {
    console.error("❌ Fetch Error:", err);
    res.status(500).json({ error: err.message });
  }
});
// ================= DB CONNECTION + SERVER START =================
async function startServer() {
  try {
    await mongoose.connect("mongodb://127.0.0.1:27017/blockchainDB", {
      serverSelectionTimeoutMS: 5000
    });

    console.log("✅ MongoDB Connected");

    app.listen(5000, () => {
      console.log("🚀 Server running on port 5000");
    });

  } catch (err) {
    console.error("❌ DB Connection Failed:", err);
  }
}

startServer();