require('dotenv').config();
const express = require('express');
const http = require('http');
const cors = require('cors');
const mongoose = require('mongoose');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const { Server } = require('socket.io');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: process.env.CLIENT_URL || 'http://localhost:5173', methods: ['GET','POST','PATCH','DELETE'] } });
app.use(cors({ origin: process.env.CLIENT_URL || 'http://localhost:5173' }));
app.use(express.json());

const User = mongoose.model('User', new mongoose.Schema({
  name: { type: String, required: true, trim: true },
  email: { type: String, required: true, unique: true, lowercase: true, trim: true },
  passwordHash: { type: String, required: true },
  role: { type: String, enum: ['student','staff','admin'], default: 'student' },
  refreshTokenHash: { type: String, default: null }
}, { timestamps: true }));

const MenuItem = mongoose.model('MenuItem', new mongoose.Schema({
  name: { type: String, required: true, trim: true },
  description: { type: String, default: '' },
  category: { type: String, default: 'Other' },
  price: { type: Number, required: true, min: 0 },
  available: { type: Boolean, default: true }
}, { timestamps: true }));

const Order = mongoose.model('Order', new mongoose.Schema({
  user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  items: [{ menuItem: { type: mongoose.Schema.Types.ObjectId, ref: 'MenuItem' }, name: String, price: Number, quantity: { type: Number, min: 1 } }],
  total: { type: Number, required: true },
  tokenNumber: { type: String, required: true, unique: true },
  pickupSlot: { type: String, required: true },
  status: { type: String, enum: ['placed','preparing','ready'], default: 'placed' }
}, { timestamps: true }));

const signAccess = user => jwt.sign({ sub: user._id.toString(), role: user.role }, process.env.JWT_ACCESS_SECRET, { expiresIn: `${process.env.ACCESS_TOKEN_MINUTES || 15}m` });
const hashToken = token => crypto.createHash('sha256').update(token).digest('hex');
const safeUser = user => ({ id: user._id, name: user.name, email: user.email, role: user.role });

async function issueTokens(user) {
  const accessToken = signAccess(user);
  const refreshToken = jwt.sign({ sub: user._id.toString(), nonce: crypto.randomUUID() }, process.env.JWT_REFRESH_SECRET, { expiresIn: `${process.env.REFRESH_TOKEN_DAYS || 7}d` });
  user.refreshTokenHash = hashToken(refreshToken);
  await user.save();
  return { accessToken, refreshToken, user: safeUser(user) };
}
function auth(req, res, next) {
  const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  if (!token) return res.status(401).json({ message: 'Access token required' });
  try { req.auth = jwt.verify(token, process.env.JWT_ACCESS_SECRET); next(); }
  catch { return res.status(401).json({ message: 'Access token invalid or expired' }); }
}
const allow = (...roles) => (req, res, next) => roles.includes(req.auth.role) ? next() : res.status(403).json({ message: 'You do not have permission for this action' });
const asyncRoute = fn => (req,res,next) => Promise.resolve(fn(req,res,next)).catch(next);

app.get('/api/health', (req,res) => res.json({ status: 'ok', service: 'CanteenQ API' }));

app.post('/api/auth/register', asyncRoute(async (req,res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password || password.length < 8) return res.status(400).json({ message: 'Name, valid email and password (at least 8 characters) are required' });
  const exists = await User.findOne({ email: email.toLowerCase() });
  if (exists) return res.status(409).json({ message: 'Email is already registered' });
  let role = 'student';
  if (process.env.ALLOW_ROLE_REGISTRATION === 'true' && ['staff','admin'].includes(req.body.role)) role = req.body.role;
  const user = await User.create({ name, email, passwordHash: await bcrypt.hash(password, 12), role });
  res.status(201).json(await issueTokens(user));
}));

app.post('/api/auth/login', asyncRoute(async (req,res) => {
  const user = await User.findOne({ email: String(req.body.email || '').toLowerCase() });
  if (!user || !(await bcrypt.compare(req.body.password || '', user.passwordHash))) return res.status(401).json({ message: 'Invalid email or password' });
  res.json(await issueTokens(user));
}));

app.post('/api/auth/refresh', asyncRoute(async (req,res) => {
  const token = req.body.refreshToken;
  if (!token) return res.status(401).json({ message: 'Refresh token required' });
  let payload;
  try { payload = jwt.verify(token, process.env.JWT_REFRESH_SECRET); } catch { return res.status(401).json({ message: 'Refresh token invalid or expired' }); }
  const user = await User.findById(payload.sub);
  if (!user || user.refreshTokenHash !== hashToken(token)) return res.status(401).json({ message: 'Refresh token revoked' });
  res.json(await issueTokens(user));
}));

app.post('/api/auth/logout', auth, asyncRoute(async (req,res) => {
  await User.findByIdAndUpdate(req.auth.sub, { refreshTokenHash: null });
  res.json({ message: 'Logged out' });
}));
app.get('/api/auth/me', auth, asyncRoute(async (req,res) => {
  const user = await User.findById(req.auth.sub).select('name email role');
  if (!user) return res.status(404).json({ message: 'User not found' });
  res.json({ user: safeUser(user) });
}));

app.get('/api/menu', asyncRoute(async (req,res) => res.json(await MenuItem.find().sort({ category: 1, name: 1 }))));
app.post('/api/menu', auth, allow('staff','admin'), asyncRoute(async (req,res) => {
  const { name, price } = req.body;
  if (!name || !Number.isFinite(Number(price)) || Number(price) < 0) return res.status(400).json({ message: 'Name and a valid non-negative price are required' });
  res.status(201).json(await MenuItem.create({ ...req.body, price: Number(price) }));
}));
app.patch('/api/menu/:id', auth, allow('staff','admin'), asyncRoute(async (req,res) => {
  const allowed = {};
  ['name','description','category','available'].forEach(k => { if (req.body[k] !== undefined) allowed[k] = req.body[k]; });
  if (req.body.price !== undefined) {
    if (!Number.isFinite(Number(req.body.price)) || Number(req.body.price) < 0) return res.status(400).json({ message: 'Invalid price' });
    allowed.price = Number(req.body.price);
  }
  const item = await MenuItem.findByIdAndUpdate(req.params.id, allowed, { new: true, runValidators: true });
  if (!item) return res.status(404).json({ message: 'Menu item not found' });
  res.json(item);
}));
app.delete('/api/menu/:id', auth, allow('staff','admin'), asyncRoute(async (req,res) => {
  const item = await MenuItem.findByIdAndDelete(req.params.id);
  if (!item) return res.status(404).json({ message: 'Menu item not found' });
  res.json({ message: 'Menu item deleted' });
}));

function dateKey(date = new Date()) {
  const y = date.getFullYear(), m = String(date.getMonth()+1).padStart(2,'0'), d = String(date.getDate()).padStart(2,'0');
  return `${y}${m}${d}`;
}
app.post('/api/orders', auth, asyncRoute(async (req,res) => {
  const { items, pickupSlot } = req.body;
  if (!Array.isArray(items) || !items.length || !/^([01]\d|2[0-3]):[0-5]\d$/.test(pickupSlot || '')) return res.status(400).json({ message: 'Choose at least one item and a valid pickup slot (HH:MM)' });
  const ids = items.map(i => i.menuItem);
  const menu = await MenuItem.find({ _id: { $in: ids }, available: true });
  if (menu.length !== new Set(ids).size) return res.status(400).json({ message: 'One or more selected items are unavailable' });
  const orderItems = menu.map(item => {
    const input = items.find(i => String(i.menuItem) === String(item._id));
    const quantity = Number(input.quantity);
    if (!Number.isInteger(quantity) || quantity < 1 || quantity > 20) throw Object.assign(new Error('Quantity must be between 1 and 20'), { status: 400 });
    return { menuItem: item._id, name: item.name, price: item.price, quantity };
  });
  const total = orderItems.reduce((sum, item) => sum + item.price * item.quantity, 0);
  const prefix = `CQ-${dateKey()}-`;
  const last = await Order.findOne({ tokenNumber: new RegExp(`^${prefix}`) }).sort({ createdAt: -1 });
  const next = last ? Number(last.tokenNumber.split('-').pop()) + 1 : 1;
  const order = await Order.create({ user: req.auth.sub, items: orderItems, total, pickupSlot, tokenNumber: `${prefix}${String(next).padStart(3,'0')}` });
  const populated = await Order.findById(order._id).populate('user','name email');
  io.emit('order:new', populated);
  res.status(201).json(populated);
}));

app.get('/api/orders/mine', auth, asyncRoute(async (req,res) => {
  res.json(await Order.find({ user: req.auth.sub }).sort({ createdAt: -1 }));
}));
app.get('/api/orders', auth, allow('staff','admin'), asyncRoute(async (req,res) => {
  const filter = {};
  if (req.query.status) filter.status = req.query.status;
  if (req.query.pickupSlot) filter.pickupSlot = req.query.pickupSlot;
  res.json(await Order.find(filter).populate('user','name email').sort({ createdAt: 1 }));
}));
app.patch('/api/orders/:id/status', auth, allow('staff','admin'), asyncRoute(async (req,res) => {
  const allowed = ['placed','preparing','ready'];
  if (!allowed.includes(req.body.status)) return res.status(400).json({ message: 'Invalid order status' });
  const order = await Order.findByIdAndUpdate(req.params.id, { status: req.body.status }, { new: true }).populate('user','name email');
  if (!order) return res.status(404).json({ message: 'Order not found' });
  io.emit('order:updated', order);
  res.json(order);
}));
app.get('/api/reports/daily', auth, allow('staff','admin'), asyncRoute(async (req,res) => {
  const from = new Date(); from.setHours(0,0,0,0);
  const to = new Date(from); to.setDate(to.getDate()+1);
  const [sales] = await Order.aggregate([
    { $match: { createdAt: { $gte: from, $lt: to } } },
    { $group: { _id: null, revenue: { $sum: '$total' }, orderCount: { $sum: 1 } } }
  ]);
  const popular = await Order.aggregate([
    { $match: { createdAt: { $gte: from, $lt: to } } }, { $unwind: '$items' },
    { $group: { _id: '$items.name', quantity: { $sum: '$items.quantity' }, revenue: { $sum: { $multiply: ['$items.price','$items.quantity'] } } } },
    { $sort: { quantity: -1 } }, { $limit: 10 }
  ]);
  const slots = await Order.aggregate([
    { $match: { createdAt: { $gte: from, $lt: to } } },
    { $group: { _id: '$pickupSlot', ordersDue: { $sum: 1 } } }, { $sort: { _id: 1 } }
  ]);
  res.json({ date: from.toISOString().slice(0,10), revenue: sales?.revenue || 0, orderCount: sales?.orderCount || 0, popularItems: popular, pickupSlots: slots });
}));

app.use((req,res) => res.status(404).json({ message: 'API route not found' }));
app.use((err,req,res,next) => {
  console.error(err);
  res.status(err.status || (err.name === 'ValidationError' ? 400 : 500)).json({ message: err.message || 'Server error' });
});

const PORT = process.env.PORT || 5000;
mongoose.connect(process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/canteenq')
  .then(() => server.listen(PORT, () => console.log(`CanteenQ API running at http://localhost:${PORT}`)))
  .catch(err => { console.error('MongoDB connection failed:', err.message); process.exit(1); });
