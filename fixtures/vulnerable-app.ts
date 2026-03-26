// Intentionally vulnerable Express app for VibeCheck demo
// DO NOT deploy this code — it contains real vulnerabilities

import express from "express";
import jwt from "jsonwebtoken";
import { Pool } from "pg";

const app = express();
app.use(express.json());

// Hardcoded secret
const JWT_SECRET = "super-secret-key-12345";
const db = new Pool({ connectionString: process.env.DATABASE_URL });

// SQL Injection — user input directly in query
app.get("/api/users", async (req, res) => {
  const name = req.query.name;
  const result = await db.query(`SELECT * FROM users WHERE name = '${name}'`);
  res.json(result.rows);
});

// JWT without algorithm validation
app.post("/api/login", async (req, res) => {
  const { username, password } = req.body;
  const user = await db.query(`SELECT * FROM users WHERE username = '${username}' AND password = '${password}'`);
  if (user.rows.length > 0) {
    const token = jwt.sign({ userId: user.rows[0].id, role: user.rows[0].role }, JWT_SECRET);
    res.json({ token });
  } else {
    res.status(401).json({ error: "Invalid credentials" });
  }
});

// No auth check — IDOR
app.get("/api/users/:id/profile", async (req, res) => {
  const result = await db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);
  res.json(result.rows[0]);
});

// XSS — unsanitized user input in HTML
app.get("/search", (req, res) => {
  const query = req.query.q;
  res.send(`<html><body><h1>Results for: ${query}</h1></body></html>`);
});

// Command injection
app.post("/api/ping", (req, res) => {
  const { host } = req.body;
  const { execSync } = require("child_process");
  const result = execSync(`ping -c 1 ${host}`);
  res.send(result.toString());
});

// Overly permissive CORS
app.use((req, res, next) => {
  res.header("Access-Control-Allow-Origin", "*");
  res.header("Access-Control-Allow-Headers", "*");
  next();
});

// Path traversal
app.get("/api/files/:filename", (req, res) => {
  const fs = require("fs");
  const content = fs.readFileSync(`./uploads/${req.params.filename}`);
  res.send(content);
});

// Mass assignment
app.put("/api/users/:id", async (req, res) => {
  const updates = req.body; // No field filtering — attacker can set role: "admin"
  await db.query(`UPDATE users SET ${Object.entries(updates).map(([k, v]) => `${k} = '${v}'`).join(", ")} WHERE id = ${req.params.id}`);
  res.json({ success: true });
});

app.listen(3000, () => console.log("Server running on :3000"));
