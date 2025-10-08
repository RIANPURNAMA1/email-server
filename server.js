// 📦 Import package
const express = require("express");
const cors = require("cors");
const nodemailer = require("nodemailer");
const multer = require("multer");
const dotenv = require("dotenv");
const mysql = require("mysql2/promise");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const { google } = require("googleapis");
const fs = require("fs");
const path = require("path");

// 🔧 Konfigurasi dotenv
dotenv.config();
const app = express();
const upload = multer({ storage: multer.memoryStorage() });

// ✅ CORS
app.use(
  cors({
    origin: "http://localhost:5173", 
    methods: ["GET", "POST", "PUT", "DELETE"],
    allowedHeaders: ["Content-Type", "Authorization"],
    credentials: true,
  })
);

app.use(express.json());

// 🗄️ Koneksi Database
const db = mysql.createPool({
  host: "localhost",
  user: "root",
  password: "",
  database: "email_system",
});

// 🔐 Middleware verifikasi JWT
const verifyToken = (req, res, next) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ error: "Token tidak ditemukan." });

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET || "secretkey123");
    req.user = decoded;
    next();
  } catch (err) {
    return res.status(403).json({ error: "Token tidak valid." });
  }
};

// 👤 Endpoint Login
app.post("/login", async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password)
    return res.status(400).json({ error: "Email dan password wajib diisi." });

  try {
    const [rows] = await db.query("SELECT * FROM users WHERE email = ?", [email]);
    if (rows.length === 0)
      return res.status(404).json({ error: "Email tidak ditemukan." });

    const user = rows[0];
    const isValid = await bcrypt.compare(password, user.password);
    if (!isValid)
      return res.status(401).json({ error: "Password salah." });

    const token = jwt.sign(
      { id: user.id, email: user.email },
      process.env.JWT_SECRET || "secretkey123",
      { expiresIn: "6h" }
    );

    res.json({
      message: "Login berhasil!",
      token,
      user: { id: user.id, name: user.name, email: user.email },
    });
  } catch (error) {
    console.error("❌ Error login:", error.message);
    res.status(500).json({ error: "Terjadi kesalahan server." });
  }
});

// 📤 Kirim Email & Simpan ke Database
app.post("/send-email", verifyToken, upload.single("file"), async (req, res) => {
  const { to, subject, message } = req.body;
  const file = req.file;
  const userId = req.user?.id || null; 

  if (!to || !subject || !message) {
    return res.status(400).json({ error: "Semua field wajib diisi." });
  }

  let savedFilename = null;
  if (file) {
    const uploadDir = path.join(__dirname, "uploads");
    if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir);
    const uploadPath = path.join(uploadDir, file.originalname);
    fs.writeFileSync(uploadPath, file.buffer);
    savedFilename = file.originalname;
  }

  try {
    const transporter = nodemailer.createTransport({
      service: "gmail",
      auth: {
        user: process.env.EMAIL_USER,
        pass: process.env.EMAIL_PASS,
      },
    });

    const mailOptions = {
      from: process.env.EMAIL_USER,
      to,
      subject,
      text: message,
      attachments: file
        ? [
            {
              filename: file.originalname,
              path: path.join(__dirname, "uploads", file.originalname),
            },
          ]
        : [],
    };

    await transporter.sendMail(mailOptions);

    await db.query(
      `INSERT INTO email_logs 
       (user_id, to_email, subject, message, filename, mimetype, status) 
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [
        userId,
        to,
        subject,
        message,
        savedFilename,
        file ? file.mimetype : null,
        "terkirim",
      ]
    );

    res.status(200).json({ message: "✅ Email berhasil dikirim dan disimpan ke database!" });
  } catch (error) {
    console.error("❌ Gagal mengirim email:", error.message);

    await db.query(
      `INSERT INTO email_logs 
       (user_id, to_email, subject, message, filename, mimetype, status) 
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [
        userId,
        to,
        subject,
        message,
        savedFilename,
        file ? file.mimetype : null,
        "gagal",
      ]
    );

    res.status(500).json({ error: `Gagal mengirim email: ${error.message}` });
  }
});

app.get("/email-status", verifyToken, async (req, res) => { const [rows] = await db.execute("SELECT * FROM email_logs ORDER BY id DESC LIMIT 10"); res.json(rows); }); // 🧪 Endpoint test app.get("/coba", (req, res) => { res.json("berhasil"); });

// 📩 Ambil daftar pesan Gmail dan simpan lampiran di server
const oAuth2Client = new google.auth.OAuth2(
  process.env.CLIENT_ID,
  process.env.CLIENT_SECRET,
  process.env.REDIRECT_URI
);
oAuth2Client.setCredentials({ refresh_token: process.env.REFRESH_TOKEN });

app.get("/api/monitor/messages", verifyToken, async (req, res) => {
  try {
    const gmail = google.gmail({ version: "v1", auth: oAuth2Client });
    const list = await gmail.users.messages.list({
      userId: "me",
      maxResults: 20,
      q: "in:inbox",
    });

    const messages = await Promise.all(
      (list.data.messages || []).map(async (msg) => {
        const full = await gmail.users.messages.get({ userId: "me", id: msg.id });
        const payload = full.data.payload;
        const headers = payload.headers;
        const getHeader = (name) =>
          headers.find((h) => h.name.toLowerCase() === name.toLowerCase())?.value || "";

        const attachments = [];
        if (payload.parts) {
          for (const part of payload.parts) {
            if (part.filename && part.body?.attachmentId) {
              // Ambil attachment dari Gmail
              const att = await gmail.users.messages.attachments.get({
                userId: "me",
                messageId: msg.id,
                id: part.body.attachmentId,
              });

              const data = Buffer.from(att.data.data, "base64");

              // Simpan ke server
              const uploadDir = path.join(__dirname, "uploads");
              if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir);
              const filePath = path.join(uploadDir, part.filename);
              fs.writeFileSync(filePath, data);

              attachments.push({
                filename: part.filename,
                mimeType: part.mimeType,
                url: `http://localhost:8000/api/download/${part.filename}`,
              });
            }
          }
        }

        return {
          id: msg.id,
          from_email: getHeader("From"),
          subject: getHeader("Subject"),
          received_at: getHeader("Date"),
          body: Buffer.from(payload.parts?.[0]?.body?.data || "", "base64").toString("utf-8"),
          is_read: !full.data.labelIds?.includes("UNREAD"),
          attachments,
        };
      })
    );

    res.json({ total: messages.length, data: messages });
  } catch (err) {
    console.error("❌ Gagal ambil pesan:", err.message);
    res.status(500).json({ error: "Gagal mengambil pesan Gmail." });
  }
});

// 📤 Endpoint download attachment
app.get("/api/download/:filename", verifyToken, (req, res) => {
  const filePath = path.join(__dirname, "uploads", req.params.filename);

  if (!fs.existsSync(filePath)) return res.status(404).json({ error: "File tidak ditemukan" });

  res.download(filePath, req.params.filename);
});

// 🌐 Jalankan server
const PORT = 8000;
app.listen(PORT, () => console.log(`🚀 Server berjalan di http://localhost:${PORT}`));
