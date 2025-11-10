FashionFlow Backend (FastAPI)

What this provides
- User auth (register, login, profile) via JWT
- Products with filtering, sorting, pagination
- Categories basics
- Orders with Stripe PaymentIntent + webhook placeholder
- Cloudinary image upload endpoint
- Simple seed route to create sample products and an admin user

Environment variables (.env)
- DATABASE_URL=
- DATABASE_NAME=
- JWT_SECRET=
- FRONTEND_URL=
- STRIPE_SECRET_KEY=
- STRIPE_WEBHOOK_SECRET=
- CLOUDINARY_CLOUD_NAME=
- CLOUDINARY_API_KEY=
- CLOUDINARY_API_SECRET=

Run locally
1) Ensure MongoDB connection env vars are set
2) pip install -r requirements.txt
3) uvicorn main:app --reload --port 8000

Notes
- Create an admin by calling POST /api/dev/seed then login with admin@fashionflow.dev / admin123
- For Cloudinary upload, send multipart/form-data with file field to /api/upload (admin auth required)
- For Stripe, set STRIPE_SECRET_KEY. Webhook secret optional for signature verification.
