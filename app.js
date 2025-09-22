const express = require('express');
const mysql = require('mysql2/promise');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const session = require('express-session');
const bodyParser = require('body-parser');
require('dotenv').config();

const app = express();
const port = 3000;

// Middleware
app.use(bodyParser.urlencoded({ extended: true }));
app.use(express.static('public'));
app.use(session({
  secret: process.env.SESSION_SECRET || 'rahasia-sangat-rahasia',
  resave: false,
  saveUninitialized: true,
  cookie: { secure: false } // Set true jika menggunakan HTTPS
}));

// Koneksi Database
const dbConfig = {
  host: process.env.DB_HOST || 'localhost',
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASSWORD || '',
  database: process.env.DB_NAME || 'encrypted_website'
};

// Fungsi enkripsi URL
function encryptURL(text) {
  const algorithm = 'aes-256-cbc';
  const key = crypto.scryptSync(process.env.ENCRYPTION_KEY || 'default-key', 'salt', 32);
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv(algorithm, key, iv);
  let encrypted = cipher.update(text, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  return `${iv.toString('hex')}:${encrypted}`;
}

// Fungsi dekripsi URL
function decryptURL(encryptedText) {
  try {
    const [ivHex, encryptedData] = encryptedText.split(':');
    const algorithm = 'aes-256-cbc';
    const key = crypto.scryptSync(process.env.ENCRYPTION_KEY || 'default-key', 'salt', 32);
    const iv = Buffer.from(ivHex, 'hex');
    const decipher = crypto.createDecipheriv(algorithm, key, iv);
    let decrypted = decipher.update(encryptedData, 'hex', 'utf8');
    decrypted += decipher.final('utf8');
    return decrypted;
  } catch (error) {
    return null;
  }
}

// Routes
app.get('/', (req, res) => {
  res.sendFile(__dirname + '/views/home.html');
});

app.get('/register', (req, res) => {
  res.sendFile(__dirname + '/views/register.html');
});

app.post('/register', async (req, res) => {
  try {
    const { username, email, password } = req.body;
    const hashedPassword = await bcrypt.hash(password, 10);

    const connection = await mysql.createConnection(dbConfig);
    const [result] = await connection.execute(
      'INSERT INTO users (username, email, password) VALUES (?, ?, ?)',
      [username, email, hashedPassword]
    );

    await connection.end();

    // Generate encrypted user ID untuk URL
    const encryptedUserId = encryptURL(result.insertId.toString());
    res.redirect(`/profile/${encryptedUserId}`);
  } catch (error) {
    console.error(error);
    res.status(500).send('Error during registration');
  }
});

app.get('/login', (req, res) => {
  res.sendFile(__dirname + '/views/login.html');
});

app.post('/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    const connection = await mysql.createConnection(dbConfig);
    const [rows] = await connection.execute(
      'SELECT * FROM users WHERE email = ?',
      [email]
    );

    await connection.end();

    if (rows.length === 0) {
      return res.status(401).send('Invalid email or password');
    }

    const user = rows[0];
    const isValidPassword = await bcrypt.compare(password, user.password);

    if (!isValidPassword) {
      return res.status(401).send('Invalid email or password');
    }

    // Set session
    req.session.userId = user.id;

    // Generate encrypted user ID untuk URL
    const encryptedUserId = encryptURL(user.id.toString());
    res.redirect(`/profile/${encryptedUserId}`);
  } catch (error) {
    console.error(error);
    res.status(500).send('Error during login');
  }
});

app.get('/profile/:encryptedId', async (req, res) => {
  try {
    const decryptedId = decryptURL(req.params.encryptedId);

    if (!decryptedId) {
      return res.status(404).send('Invalid profile link');
    }

    const connection = await mysql.createConnection(dbConfig);
    const [rows] = await connection.execute(
      'SELECT id, username, email FROM users WHERE id = ?',
      [decryptedId]
    );

    await connection.end();

    if (rows.length === 0) {
      return res.status(404).send('User not found');
    }

    const user = rows[0];
    res.send(`
      <h1>Profile Page</h1>
      <p>Username: ${user.username}</p>
      <p>Email: ${user.email}</p>
      <a href="/">Home</a>
    `);
  } catch (error) {
    console.error(error);
    res.status(500).send('Error loading profile');
  }
});

app.listen(port, () => {
  console.log(`Server running at http://localhost:${port}`);
});
