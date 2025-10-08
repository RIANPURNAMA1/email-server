// seeder.js
const mysql = require("mysql2/promise");
const bcrypt = require("bcrypt");

(async () => {
  const connection = await mysql.createConnection({
    host: "localhost",
    user: "root",
    password: "", // ubah jika ada password MySQL
    database: "email_system",
  });

  const passwordHash = await bcrypt.hash("123456", 10);

  await connection.execute(
    `INSERT INTO users (name, email, password) VALUES (?, ?, ?)`,
    ["Admin Utama", "admin@gmail.com", passwordHash]
  );

  console.log("✅ Seeder berhasil: admin@gmail.com | password: 123456");
  await connection.end();
})();
