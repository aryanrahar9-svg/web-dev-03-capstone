# CanteenQ – Canteen Ordering with Live Token

A full-stack capstone starter built with Express, MongoDB/Mongoose, React, JWT, bcrypt, and Socket.IO.

## Requirements
- Node.js 18+
- MongoDB local installation or MongoDB Atlas connection string

## 1. Configure and run the backend
```bash
cd backend
copy .env.example .env
```
On macOS/Linux use `cp .env.example .env`. Edit `.env` and set `MONGO_URI`, `JWT_ACCESS_SECRET`, and `JWT_REFRESH_SECRET`.

```bash
npm install
npm run dev
```
Backend: http://localhost:5000

## 2. Run the frontend (new terminal)
```bash
cd frontend
npm install
npm run dev
```
Frontend: http://localhost:5173

## Demo accounts
Register a new account using the UI. The first registered account is a student.
To create staff/admin accounts for local testing, set `ALLOW_ROLE_REGISTRATION=true` in backend `.env`, register with the desired role, then set it back to `false`. Do not enable this on a public deployment.

## Main features
- Register/login, bcrypt password hashing, short-lived access JWT and rotating refresh token stored hashed in MongoDB.
- Roles: student, staff, admin; staff/admin protected routes.
- Menu CRUD and availability toggle.
- Server-side order total and daily token number.
- Pickup slots and live order status events over Socket.IO.
- Student order history; staff order queue and status updates.
- Daily sales and most-ordered-item aggregation report.

## Notes
- API errors are returned as JSON.
- Token numbers are unique per calendar day (format `CQ-YYYYMMDD-001`).
- This is a learning/capstone implementation. Before production, add rate limiting, email verification, stronger refresh-token/device management, audit logging, HTTPS, and deployment secrets.
