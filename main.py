import os
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from fastapi import FastAPI, HTTPException, Depends, Header, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, EmailStr
from passlib.context import CryptContext
import jwt
from jwt import PyJWTError

from database import db

# Optional external services
import stripe
from cloudinary.uploader import upload as cloudinary_upload
from cloudinary.utils import cloudinary_url
import cloudinary

# ----- Environment & Config -----
from dotenv import load_dotenv
load_dotenv()

JWT_SECRET = os.getenv("JWT_SECRET", "dev_secret_change_me")
JWT_EXPIRES_MIN = int(os.getenv("JWT_EXPIRES_MIN", "60"))

FRONTEND_URL = os.getenv("FRONTEND_URL", "*")

STRIPE_SECRET_KEY = os.getenv("STRIPE_SECRET_KEY")
if STRIPE_SECRET_KEY:
    stripe.api_key = STRIPE_SECRET_KEY

cloud_name = os.getenv("CLOUDINARY_CLOUD_NAME")
api_key = os.getenv("CLOUDINARY_API_KEY")
api_secret = os.getenv("CLOUDINARY_API_SECRET")
if cloud_name and api_key and api_secret:
    cloudinary.config(cloud_name=cloud_name, api_key=api_key, api_secret=api_secret)

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

app = FastAPI(title="FashionFlow API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[FRONTEND_URL] if FRONTEND_URL != "*" else ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ----- Pydantic Models -----
class RegisterPayload(BaseModel):
    name: str
    email: EmailStr
    password: str

class LoginPayload(BaseModel):
    email: EmailStr
    password: str

class UserOut(BaseModel):
    id: str
    name: str
    email: EmailStr
    role: str = "user"

class UpdateProfilePayload(BaseModel):
    name: Optional[str] = None
    email: Optional[EmailStr] = None
    password: Optional[str] = None

class ProductIn(BaseModel):
    title: str
    description: Optional[str] = None
    price: float
    category: str
    brand: Optional[str] = None
    stock: int = 0
    images: List[str] = []
    colors: List[str] = []
    sizes: List[str] = []
    featured: bool = False

class ProductOut(ProductIn):
    id: str
    slug: str
    created_at: datetime

class CategoryIn(BaseModel):
    name: str
    parent: Optional[str] = None

class OrderItem(BaseModel):
    product_id: str
    title: str
    price: float
    quantity: int
    image: Optional[str] = None
    color: Optional[str] = None
    size: Optional[str] = None

class Address(BaseModel):
    full_name: str
    line1: str
    line2: Optional[str] = None
    city: str
    state: str
    postal_code: str
    country: str

class CreateOrderPayload(BaseModel):
    items: List[OrderItem]
    address: Address
    coupon: Optional[str] = None

class OrderOut(BaseModel):
    id: str
    user_id: str
    items: List[OrderItem]
    address: Address
    subtotal: float
    discount: float
    tax: float
    total: float
    status: str
    payment_intent_id: Optional[str] = None
    created_at: datetime

# ----- Utility Functions -----

def create_slug(title: str) -> str:
    import re
    base = re.sub(r"[^a-zA-Z0-9]+", "-", title.lower()).strip('-')
    slug = base
    i = 1
    while db["product"].find_one({"slug": slug}):
        i += 1
        slug = f"{base}-{i}"
    return slug


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(password: str, hashed: str) -> bool:
    return pwd_context.verify(password, hashed)


def create_token(data: dict, expires_minutes: int = JWT_EXPIRES_MIN) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(minutes=expires_minutes)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, JWT_SECRET, algorithm="HS256")


def decode_token(token: str) -> dict:
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid or expired token")


async def get_current_user(authorization: Optional[str] = Header(None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Not authenticated")
    token = authorization.split(" ", 1)[1]
    payload = decode_token(token)
    uid = payload.get("sub")
    if not uid:
        raise HTTPException(status_code=401, detail="Invalid token payload")
    user = db["user"].find_one({"_id": uid})
    if not user:
        # Tokens created using string ids; we also try ObjectId
        from bson import ObjectId
        try:
            user = db["user"].find_one({"_id": ObjectId(uid)})
        except Exception:
            user = None
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    return user


def require_admin(user):
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin only")

# ----- Routes -----

@app.get("/")
def root():
    return {"name": "FashionFlow API", "status": "ok"}

# Auth
@app.post("/api/auth/register", response_model=UserOut)
def register(payload: RegisterPayload):
    exists = db["user"].find_one({"email": payload.email})
    if exists:
        raise HTTPException(status_code=400, detail="Email already in use")
    doc = {
        "name": payload.name,
        "email": payload.email,
        "password": hash_password(payload.password),
        "role": "user",
        "created_at": datetime.now(timezone.utc),
        "updated_at": datetime.now(timezone.utc),
    }
    res = db["user"].insert_one(doc)
    user_out = UserOut(id=str(res.inserted_id), name=doc["name"], email=doc["email"], role=doc["role"]) 
    return user_out

@app.post("/api/auth/login")
def login(payload: LoginPayload):
    user = db["user"].find_one({"email": payload.email})
    if not user or not verify_password(payload.password, user.get("password", "")):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    sub = str(user["_id"]) if "_id" in user else user.get("id")
    token = create_token({"sub": sub, "role": user.get("role", "user")})
    return {"token": token, "user": {"id": sub, "name": user["name"], "email": user["email"], "role": user.get("role", "user")}}

@app.get("/api/auth/me", response_model=UserOut)
async def me(user=Depends(get_current_user)):
    return UserOut(id=str(user["_id"]), name=user["name"], email=user["email"], role=user.get("role", "user"))

@app.put("/api/auth/profile", response_model=UserOut)
async def update_profile(payload: UpdateProfilePayload, user=Depends(get_current_user)):
    update = {}
    if payload.name: update["name"] = payload.name
    if payload.email: update["email"] = payload.email
    if payload.password: update["password"] = hash_password(payload.password)
    if not update:
        return UserOut(id=str(user["_id"]), name=user["name"], email=user["email"], role=user.get("role", "user"))
    update["updated_at"] = datetime.now(timezone.utc)
    db["user"].update_one({"_id": user["_id"]}, {"$set": update})
    new_user = db["user"].find_one({"_id": user["_id"]})
    return UserOut(id=str(new_user["_id"]), name=new_user["name"], email=new_user["email"], role=new_user.get("role", "user"))

# Products
@app.get("/api/products")
def list_products(q: Optional[str] = None, category: Optional[str] = None, brand: Optional[str] = None,
                  sort: Optional[str] = None, page: int = 1, limit: int = 12, featured: Optional[bool] = None):
    filters = {}
    if q:
        filters["$or"] = [
            {"title": {"$regex": q, "$options": "i"}},
            {"description": {"$regex": q, "$options": "i"}},
        ]
    if category:
        filters["category"] = category
    if brand:
        filters["brand"] = brand
    if featured is not None:
        filters["featured"] = featured

    sort_map = {"price_asc": ("price", 1), "price_desc": ("price", -1), "newest": ("created_at", -1)}
    sort_tuple = sort_map.get(sort, ("created_at", -1))

    total = db["product"].count_documents(filters)
    cursor = db["product"].find(filters).sort([sort_tuple]).skip((page - 1) * limit).limit(limit)
    items = []
    for p in cursor:
        p["id"] = str(p.pop("_id"))
        items.append(p)
    return {"items": items, "total": total, "page": page, "pages": (total + limit - 1)//limit}

@app.get("/api/products/{slug}")
def get_product(slug: str):
    p = db["product"].find_one({"slug": slug})
    if not p:
        from bson import ObjectId
        try:
            p = db["product"].find_one({"_id": ObjectId(slug)})
        except Exception:
            p = None
    if not p:
        raise HTTPException(status_code=404, detail="Product not found")
    p["id"] = str(p.pop("_id"))
    return p

@app.post("/api/products", response_model=ProductOut)
async def create_product(payload: ProductIn, user=Depends(get_current_user)):
    require_admin(user)
    doc = payload.model_dump()
    doc["slug"] = create_slug(payload.title)
    doc["created_at"] = datetime.now(timezone.utc)
    doc["updated_at"] = datetime.now(timezone.utc)
    res = db["product"].insert_one(doc)
    return ProductOut(id=str(res.inserted_id), slug=doc["slug"], created_at=doc["created_at"], **payload.model_dump())

@app.put("/api/products/{product_id}")
async def update_product(product_id: str, payload: ProductIn, user=Depends(get_current_user)):
    require_admin(user)
    from bson import ObjectId
    try:
        _id = ObjectId(product_id)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid product id")
    data = payload.model_dump()
    data["updated_at"] = datetime.now(timezone.utc)
    db["product"].update_one({"_id": _id}, {"$set": data})
    p = db["product"].find_one({"_id": _id})
    if not p:
        raise HTTPException(status_code=404, detail="Product not found")
    p["id"] = str(p.pop("_id"))
    return p

@app.delete("/api/products/{product_id}")
async def delete_product(product_id: str, user=Depends(get_current_user)):
    require_admin(user)
    from bson import ObjectId
    try:
        _id = ObjectId(product_id)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid product id")
    res = db["product"].delete_one({"_id": _id})
    return {"deleted": res.deleted_count == 1}

# Categories
@app.get("/api/categories")
def list_categories():
    items = []
    for c in db["category"].find({}).sort([("name", 1)]):
        c["id"] = str(c.pop("_id"))
        items.append(c)
    return {"items": items}

@app.post("/api/categories")
async def create_category(payload: CategoryIn, user=Depends(get_current_user)):
    require_admin(user)
    doc = payload.model_dump()
    doc["created_at"] = datetime.now(timezone.utc)
    doc["updated_at"] = datetime.now(timezone.utc)
    res = db["category"].insert_one(doc)
    return {"id": str(res.inserted_id), **payload.model_dump()}

# Image upload to Cloudinary (returns URL)
@app.post("/api/upload")
async def upload_image(request: Request, user=Depends(get_current_user)):
    require_admin(user)
    form = await request.form()
    file = form.get("file")
    if not file:
        raise HTTPException(status_code=400, detail="File is required")
    # Read file into bytes
    content = await file.read()
    try:
        result = cloudinary_upload(content, folder="fashionflow/products")
        url, _ = cloudinary_url(result.get("public_id"), format=result.get("format"))
        return {"url": url}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# Stripe payment intent and orders
@app.post("/api/orders")
async def create_order(payload: CreateOrderPayload, user=Depends(get_current_user)):
    # Compute totals
    subtotal = sum([item.price * item.quantity for item in payload.items])
    discount = 0.0  # TODO: implement coupon logic
    tax = round(subtotal * 0.08, 2)
    total = round(subtotal - discount + tax, 2)

    payment_intent_id = None
    client_secret = None
    if STRIPE_SECRET_KEY:
        intent = stripe.PaymentIntent.create(
            amount=int(total * 100),
            currency="usd",
            metadata={"user_id": str(user["_id"])},
            automatic_payment_methods={"enabled": True},
        )
        payment_intent_id = intent.id
        client_secret = intent.client_secret

    doc = {
        "user_id": str(user["_id"]),
        "items": [i.model_dump() for i in payload.items],
        "address": payload.address.model_dump(),
        "subtotal": subtotal,
        "discount": discount,
        "tax": tax,
        "total": total,
        "status": "pending" if payment_intent_id else "unpaid",
        "payment_intent_id": payment_intent_id,
        "created_at": datetime.now(timezone.utc),
        "updated_at": datetime.now(timezone.utc),
    }
    res = db["order"].insert_one(doc)
    return {"order_id": str(res.inserted_id), "client_secret": client_secret, "total": total}

@app.post("/api/stripe/webhook")
async def stripe_webhook(request: Request):
    payload = await request.body()
    sig_header = request.headers.get("stripe-signature")
    endpoint_secret = os.getenv("STRIPE_WEBHOOK_SECRET")
    event = None
    try:
        if endpoint_secret:
            event = stripe.Webhook.construct_event(payload, sig_header, endpoint_secret)
        else:
            event = stripe.Event.construct_from(await request.json(), stripe.api_key)
    except Exception as e:
        return JSONResponse(status_code=400, content={"error": str(e)})

    if event and event["type"] == "payment_intent.succeeded":
        intent = event["data"]["object"]
        pid = intent["id"]
        db["order"].update_one({"payment_intent_id": pid}, {"$set": {"status": "paid", "updated_at": datetime.now(timezone.utc)}})
    return {"received": True}

# Orders retrieval
@app.get("/api/orders/me")
async def my_orders(user=Depends(get_current_user)):
    items = []
    for o in db["order"].find({"user_id": str(user["_id"])}).sort([("created_at", -1)]):
        o["id"] = str(o.pop("_id"))
        items.append(o)
    return {"items": items}

@app.get("/api/admin/stats")
async def admin_stats(user=Depends(get_current_user)):
    require_admin(user)
    total_orders = db["order"].count_documents({})
    total_users = db["user"].count_documents({})
    paid = db["order"].aggregate([
        {"$match": {"status": "paid"}},
        {"$group": {"_id": None, "sum": {"$sum": "$total"}}}
    ])
    revenue = 0.0
    for p in paid:
        revenue = p.get("sum", 0.0)
    return {"orders": total_orders, "users": total_users, "revenue": revenue}

# Simple seed endpoint (dev only)
@app.post("/api/dev/seed")
def seed():
    if db["product"].count_documents({}) > 0:
        return {"seeded": True}
    samples = [
        {
            "title": "Classic Tee",
            "description": "Soft cotton t-shirt",
            "price": 25.0,
            "category": "Tops",
            "brand": "FashionFlow",
            "stock": 50,
            "images": [],
            "colors": ["black", "white"],
            "sizes": ["S", "M", "L"],
            "featured": True,
        },
        {
            "title": "Denim Jacket",
            "description": "Stylish denim for all seasons",
            "price": 79.0,
            "category": "Outerwear",
            "brand": "FashionFlow",
            "stock": 25,
            "images": [],
            "colors": ["blue"],
            "sizes": ["M", "L", "XL"],
            "featured": False,
        },
    ]
    for s in samples:
        s["slug"] = create_slug(s["title"])
        s["created_at"] = datetime.now(timezone.utc)
        s["updated_at"] = datetime.now(timezone.utc)
        db["product"].insert_one(s)
    # Create admin user if not exists
    if not db["user"].find_one({"email": "admin@fashionflow.dev"}):
        db["user"].insert_one({
            "name": "Admin",
            "email": "admin@fashionflow.dev",
            "password": hash_password("admin123"),
            "role": "admin",
            "created_at": datetime.now(timezone.utc),
            "updated_at": datetime.now(timezone.utc),
        })
    return {"seeded": True}

@app.get("/test")
def test_database():
    response = {
        "backend": "✅ Running",
        "database": "❌ Not Available",
        "database_url": None,
        "database_name": None,
        "connection_status": "Not Connected",
        "collections": []
    }
    try:
        if db is not None:
            response["database"] = "✅ Available"
            response["database_url"] = "✅ Configured"
            response["database_name"] = db.name if hasattr(db, 'name') else "✅ Connected"
            response["connection_status"] = "Connected"
            try:
                collections = db.list_collection_names()
                response["collections"] = collections[:10]
                response["database"] = "✅ Connected & Working"
            except Exception as e:
                response["database"] = f"⚠️  Connected but Error: {str(e)[:50]}"
        else:
            response["database"] = "⚠️  Available but not initialized"
    except Exception as e:
        response["database"] = f"❌ Error: {str(e)[:50]}"

    import os as _os
    response["database_url"] = "✅ Set" if _os.getenv("DATABASE_URL") else "❌ Not Set"
    response["database_name"] = "✅ Set" if _os.getenv("DATABASE_NAME") else "❌ Not Set"
    return response

if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("PORT", 8000))
    uvicorn.run(app, host="0.0.0.0", port=port)
