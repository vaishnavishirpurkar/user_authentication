const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');

const app = express();
const PORT = 5000; // यह पोर्ट 5000 पर चलेगा
const JWT_SECRET = 'my_super_secret_key_123'; // टोकन के लिए सीक्रेट की

app.use(express.json());
app.use(express.static(path.join(__dirname)));

// MongoDB कनेक्शन (यह automatic 'userAuthDB' डेटाबेस बना देगा)
mongoose.connect('mongodb://127.0.0.1:27017/userAuthDB')
  .then(() => console.log('Connected to MongoDB (User Auth) successfully!'))
  .catch(err => console.error('Could not connect to MongoDB:', err));

// User का ढांचा (Schema)
const userSchema = new mongoose.Schema({
  username: { type: String, required: true, unique: true },
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true }
});

const User = mongoose.model('User', userSchema);

// ==================== REQUIRED API ENDPOINTS ====================

// 1. POST /register -> Register a new user (Password Hashing के साथ)
app.post('/register', async (req, res) => {
  try {
    const { username, email, password } = req.body;
    if (!username || !email || !password) {
      return res.status(400).json({ message: 'All fields are required!' });
    }

    // चेक करो कि यूजर पहले से तो नहीं है
    const userExists = await User.findOne({ email });
    if (userExists) return res.status(400).json({ message: 'User already exists with this email!' });

    // पासवर्ड को हैश (Secure) करना
    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(password, salt);

    const newUser = new User({ username, email, password: hashedPassword });
    await newUser.save();

    res.status(201).json({ message: 'User registered successfully!' });
  } catch (error) { res.status(500).json({ error: error.message }); }
});

// 2. POST /login -> Login User & Return JWT Token
app.post('/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ message: 'All fields are required!' });

    // ईमेल से यूजर ढूंढो
    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({ message: 'Invalid Email or Password!' });

    // पासवर्ड चेक करो
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(400).json({ message: 'Invalid Email or Password!' });

    // JWT Token जनरेट करना
    const token = jwt.sign({ id: user._id, username: user.username }, JWT_SECRET, { expiresIn: '1h' });

    res.json({ message: 'Login successful!', token, username: user.username });
  } catch (error) { res.status(500).json({ error: error.message }); }
});

// 3. GET /profile -> Protected Route (सिर्फ लॉगिन यूजर देख सकते हैं)
app.get('/profile', async (req, res) => {
  try {
    // टोकन को हेडर से निकालना
    const token = req.headers['authorization'];
    if (!token) return res.status(401).json({ message: 'No token, authorization denied!' });

    // टोकन वेरीफाई करना
    const decoded = jwt.verify(token, JWT_SECRET);
    res.json({ message: 'Welcome to your profile!', user: decoded });
  } catch (error) {
    res.status(401).json({ message: 'Token is not valid!' });
  }
});

app.listen(PORT, () => {
  console.log(`Auth Server is running at http://localhost:${PORT}`);
});