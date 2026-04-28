const cors = require("cors");
const dotenv = require("dotenv");
const express = require("express");
const nodemailer = require("nodemailer");

dotenv.config();

const app = express();
const port = process.env.PORT || 8081;
const otpTtlMs = 5 * 60 * 1000;
const otps = new Map();
const users = new Map();
const smtpUser = process.env.SMTP_USERNAME || process.env.SMTP_USER;
const smtpPass = process.env.SMTP_PASSWORD || process.env.SMTP_PASS;
const smtpFrom = process.env.SMTP_FROM || smtpUser;

app.use(cors({ origin: process.env.CLIENT_ORIGIN || "http://localhost:5173" }));
app.use(express.json());

const createTransporter = () => {
  if (!smtpUser || !smtpPass) {
    throw new Error("SMTP_USERNAME and SMTP_PASSWORD must be set in .env");
  }

  return nodemailer.createTransport({
    service: process.env.SMTP_SERVICE || "gmail",
    auth: {
      user: smtpUser,
      pass: smtpPass,
    },
  });
};

const normalizeEmail = (email) => String(email || "").trim().toLowerCase();

const createOtp = () => String(Math.floor(100000 + Math.random() * 900000));

const validateOtp = (email, otp) => {
  const savedOtp = otps.get(email);

  if (!savedOtp) {
    return "Please request a new OTP.";
  }

  if (Date.now() > savedOtp.expiresAt) {
    otps.delete(email);
    return "OTP expired. Please request a new OTP.";
  }

  if (String(otp || "").trim() !== savedOtp.code) {
    return "Invalid OTP.";
  }

  return null;
};

app.get("/api/health", (req, res) => {
  res.json({ status: "ok" });
});

app.post("/api/auth/send-otp", async (req, res) => {
  const email = normalizeEmail(req.body.email);

  if (!email) {
    return res.status(400).json({ message: "Email is required." });
  }

  if (users.has(email)) {
    return res.status(409).json({ message: "This email is already registered." });
  }

  const code = createOtp();
  otps.set(email, {
    code,
    expiresAt: Date.now() + otpTtlMs,
    verified: false,
  });

  try {
    const transporter = createTransporter();
    await transporter.sendMail({
      from: `"Relief Connect" <${smtpFrom}>`,
      to: email,
      subject: "Your Relief Connect OTP",
      text: `Your Relief Connect registration OTP is ${code}. It expires in 5 minutes.`,
    });

    res.json({ message: "OTP sent to your email." });
  } catch (err) {
    console.error("SEND OTP EMAIL ERROR:", err);
    otps.delete(email);
    res.status(500).json({
      message: "Could not send OTP email. Check SMTP_USERNAME and SMTP_PASSWORD in .env.",
    });
  }
});

app.post("/api/auth/verify-otp", (req, res) => {
  const email = normalizeEmail(req.body.email);
  const error = validateOtp(email, req.body.otp);

  if (error) {
    return res.status(400).json({ message: error });
  }

  otps.set(email, {
    ...otps.get(email),
    verified: true,
  });

  res.json({ message: "OTP verified." });
});

app.post("/api/auth/register", (req, res) => {
  const email = normalizeEmail(req.body.email);
  const name = String(req.body.name || req.body.fullName || req.body.username || "").trim();
  const password = String(req.body.password || "");
  const role = String(req.body.role || req.body.userRole || "").trim().toLowerCase();
  const savedOtp = otps.get(email);
  const otpError = validateOtp(email, req.body.otp);

  if (!name || !email || password.length < 6 || !role) {
    return res.status(400).json({
      message: "Name, email, password with at least 6 characters, and role are required.",
    });
  }

  if (users.has(email)) {
    return res.status(409).json({ message: "This email is already registered." });
  }

  if (otpError || !savedOtp?.verified) {
    return res.status(400).json({ message: otpError || "Please verify OTP first." });
  }

  const user = { name, email, password, role };
  users.set(email, user);
  otps.delete(email);

  res.status(201).json({
    name,
    email,
    role,
  });
});

app.post("/api/auth/login", (req, res) => {
  const email = normalizeEmail(req.body.email);
  const password = String(req.body.password || "");
  const user = users.get(email);

  if (!user || user.password !== password) {
    return res.status(401).json({ message: "Invalid Email or Password" });
  }

  res.json({
    name: user.name,
    email: user.email,
    role: user.role,
  });
});

app.listen(port, () => {
  console.log(`Relief Connect API running at http://localhost:${port}/api`);
});
