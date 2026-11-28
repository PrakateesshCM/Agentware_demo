import json
import uuid
from copy import deepcopy
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, List, Optional

from fastapi import FastAPI, Request, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse
from fastapi.templating import Jinja2Templates

# ==============================================================================
# APP & DATA SETUP
# ==============================================================================
BASE_DIR = Path(__file__).resolve().parent
CATALOG_PATH = BASE_DIR / "data" / "catalog.json"

with open(CATALOG_PATH, "r", encoding="utf-8") as f:
    CATALOG = json.load(f)

STORES: Dict[str, Any] = CATALOG["stores"]
PINCODES: Dict[str, Any] = CATALOG["pincodes"]
PRODUCTS: List[Dict[str, Any]] = CATALOG["products"]
PRODUCTS_BY_ID: Dict[str, Dict[str, Any]] = {p["id"]: p for p in PRODUCTS}

COUPONS = {
    "SAVE10": {"type": "percent", "value": 10, "min_subtotal": 500, "desc": "10% off orders above ₹500"},
    "FLAT500": {"type": "flat", "value": 500, "min_subtotal": 2000, "desc": "₹500 off orders above ₹2,000"},
}

TEST_USER = {
    "email": "demo@agentware.test",
    "password": "sandbox123",
    "name": "Hari Demo",
    "address": "42 Anna Nagar, Madurai, TN 625001",
}

app = FastAPI(title="Agentware 4-Store Shopping Sandbox")
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


# ==============================================================================
# IN-MEMORY STATE (CARTS, WISHLISTS, PRE-SEEDED ORDERS)
# ==============================================================================
def _initial_orders() -> Dict[str, List[Dict[str, Any]]]:
    """Pre-seeded orders so the Monitor worker can test Track / Cancel / Return immediately."""
    return {
        "bazaar": [
            {
                "order_id": "ORD-BZ-1001",
                "date": "2026-11-24",
                "status": "Delivered",
                "returnable": True,
                "cancellable": False,
                "items": [
                    {
                        "product_id": "prod_001",
                        "title": "Dennis Lingo Men's Solid Red 100% Cotton Casual Shirt",
                        "variant": "L",
                        "qty": 1,
                        "unit_price": 699,
                    }
                ],
                "total_inr": 699,
                "address": "42 Anna Nagar, Madurai, TN 625001",
                "tracking_note": "Delivered on Nov 26 via BlueDart Express",
            },
            {
                "order_id": "ORD-BZ-1002",
                "date": "2026-11-28",
                "status": "Processing",
                "returnable": False,
                "cancellable": True,
                "items": [
                    {
                        "product_id": "prod_007",
                        "title": "Woodland Men's Reversible Black & Brown Leather Formal Belt",
                        "variant": "32-34",
                        "qty": 1,
                        "unit_price": 899,
                    }
                ],
                "total_inr": 899,
                "address": "42 Anna Nagar, Madurai, TN 625001",
                "tracking_note": "Packed at Chennai Hub — Dispatching Tonight",
            },
        ],
        "quickkart": [
            {
                "order_id": "ORD-QK-2001",
                "date": "2026-11-22",
                "status": "Delivered",
                "returnable": True,
                "cancellable": False,
                "items": [
                    {
                        "product_id": "prod_005",
                        "title": "Roadster Men's Black Biker Faux Leather Jacket",
                        "variant": "L",
                        "qty": 1,
                        "unit_price": 2199,
                    }
                ],
                "total_inr": 2199,
                "address": "42 Anna Nagar, Madurai, TN 625001",
                "tracking_note": "Delivered on Nov 25 via Ekart Logistics",
            }
        ],
        "techvault": [],
        "stylehub": [],
    }


CARTS: Dict[str, List[Dict[str, Any]]] = {s: [] for s in STORES}
WISHLISTS: Dict[str, List[str]] = {s: [] for s in STORES}
ORDERS: Dict[str, List[Dict[str, Any]]] = _initial_orders()


# ==============================================================================
# HELPERS
# ==============================================================================
def get_current_user(request: Request) -> Optional[Dict[str, str]]:
    if request.cookies.get("sandbox_user") == TEST_USER["email"]:
        return TEST_USER
    return None


def validate_store(store: str) -> Dict[str, Any]:
    if store not in STORES:
        raise HTTPException(status_code=404, detail=f"Store '{store}' not found.")
    return STORES[store]


def get_store_products(store: str) -> List[Dict[str, Any]]:
    """Returns products available in `store` with store-specific pricing flattened."""
    items = []
    for p in PRODUCTS:
        if store in p["stores"]:
            s_info = p["stores"][store]
            merged = deepcopy(p)
            merged.update(s_info)
            items.append(merged)
    return items


def cart_count(store: str) -> int:
    return sum(item["qty"] for item in CARTS[store])


def compute_cart_totals(store: str, coupon_code: str = "") -> Dict[str, Any]:
    subtotal = sum(item["unit_price"] * item["qty"] for item in CARTS[store])
    discount = 0
    coupon_msg = ""
    code = coupon_code.strip().upper()

    if code:
        if code in COUPONS:
            c = COUPONS[code]
            if subtotal >= c["min_subtotal"]:
                discount = int(subtotal * c["value"] / 100) if c["type"] == "percent" else c["value"]
                coupon_msg = f"Coupon '{code}' applied (-₹{discount:,})"
            else:
                coupon_msg = f"Coupon '{code}' requires minimum order of ₹{c['min_subtotal']:,}"
        else:
            coupon_msg = f"Invalid coupon code '{code}'"

    delivery_fee = 0 if subtotal == 0 or subtotal >= 999 else 49
    total = max(0, subtotal - discount + delivery_fee)
    return {
        "subtotal": subtotal,
        "discount": discount,
        "delivery_fee": delivery_fee,
        "total": total,
        "coupon_code": code if discount > 0 else "",
        "coupon_msg": coupon_msg,
    }


# ==============================================================================
# HUB & RESET ROUTES
# ==============================================================================
@app.get("/", response_class=HTMLResponse)
async def hub(request: Request):
    store_summaries = []
    for slug, meta in STORES.items():
        store_summaries.append({
            "slug": slug,
            **meta,
            "product_count": len(get_store_products(slug)),
            "cart_count": cart_count(slug),
            "order_count": len(ORDERS[slug]),
        })
    return templates.TemplateResponse(
        request=request,
        name="hub.html",
        context={"stores": store_summaries},
    )


@app.post("/reset")
@app.get("/reset")
async def reset_sandbox():
    global CARTS, WISHLISTS, ORDERS
    CARTS = {s: [] for s in STORES}
    WISHLISTS = {s: [] for s in STORES}
    ORDERS = _initial_orders()
    return RedirectResponse(url="/?reset=1", status_code=303)


# ==============================================================================
# AUTHENTICATION (TEST ACCOUNT LOGIN / LOGOUT)
# ==============================================================================
@app.get("/{store}/login", response_class=HTMLResponse)
async def login_page(request: Request, store: str, next: str = "", error: str = ""):
    store_meta = validate_store(store)
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={
            "store": store,
            "store_meta": store_meta,
            "next_url": next or f"/{store}",
            "error": error,
            "test_user": TEST_USER,
            "user": get_current_user(request),
            "cart_count": cart_count(store),
        },
    )


@app.post("/{store}/login")
async def login_submit(
    store: str,
    email: str = Form(...),
    password: str = Form(...),
    next_url: str = Form(""),
):
    validate_store(store)
    if email.strip() == TEST_USER["email"] and password == TEST_USER["password"]:
        target = next_url if next_url.startswith("/") else f"/{store}"
        resp = RedirectResponse(url=target, status_code=303)
        resp.set_cookie(key="sandbox_user", value=TEST_USER["email"], httponly=True)
        return resp
    return RedirectResponse(
        url=f"/{store}/login?error=Invalid+credentials&next={next_url}", status_code=303
    )


@app.get("/{store}/logout")
async def logout(store: str):
    validate_store(store)
    resp = RedirectResponse(url=f"/{store}", status_code=303)
    resp.delete_cookie("sandbox_user")
    return resp


# ==============================================================================
# STORE HOME & SEARCH / FILTER ROUTES
# ==============================================================================
@app.get("/{store}", response_class=HTMLResponse)
@app.get("/{store}/search", response_class=HTMLResponse)
async def store_catalog(
    request: Request,
    store: str,
    q: str = "",
    category: str = "",
    color: str = "",
    min_price: Optional[str] = None,
    max_price: Optional[str] = None,
    in_stock: Optional[str] = None,
    sort: str = "relevance",
):
    store_meta = validate_store(store)
    all_items = get_store_products(store)

    categories = sorted({p["category"] for p in all_items})
    colors = sorted({p["color"] for p in all_items})

    filtered = all_items
    if q.strip():
        terms = q.lower().split()
        filtered = [
            p for p in filtered
            if all(
                t in (
                    p["title"] + " " + p["brand"] + " " + p["category"] + " "
                    + p["color"] + " " + " ".join(p["specs"].values())
                ).lower()
                for t in terms
            )
        ]

    if category:
        filtered = [p for p in filtered if p["category"].lower() == category.lower()]
    if color:
        filtered = [p for p in filtered if p["color"].lower() == color.lower()]
    if min_price and min_price.isdigit():
        filtered = [p for p in filtered if p["price_inr"] >= int(min_price)]
    if max_price and max_price.isdigit():
        filtered = [p for p in filtered if p["price_inr"] <= int(max_price)]
    if in_stock == "1":
        filtered = [p for p in filtered if p["in_stock"]]

    if sort == "price_asc":
        filtered.sort(key=lambda x: x["price_inr"])
    elif sort == "price_desc":
        filtered.sort(key=lambda x: x["price_inr"], reverse=True)
    elif sort == "rating":
        filtered.sort(key=lambda x: x["rating"], reverse=True)

    return templates.TemplateResponse(
        request=request,
        name="store.html",
        context={
            "store": store,
            "store_meta": store_meta,
            "products": filtered,
            "categories": categories,
            "colors": colors,
            "filters": {
                "q": q,
                "category": category,
                "color": color,
                "min_price": min_price or "",
                "max_price": max_price or "",
                "in_stock": in_stock == "1",
                "sort": sort,
            },
            "user": get_current_user(request),
            "cart_count": cart_count(store),
            "wishlist_count": len(WISHLISTS[store]),
        },
    )


# ==============================================================================
# PRODUCT DETAIL & PINCODE CHECK
# ==============================================================================
@app.get("/{store}/product/{product_id}", response_class=HTMLResponse)
async def product_detail(request: Request, store: str, product_id: str):
    store_meta = validate_store(store)
    product = PRODUCTS_BY_ID.get(product_id)
    if not product or store not in product["stores"]:
        raise HTTPException(status_code=404, detail="Product not found in this store.")

    merged = deepcopy(product)
    merged.update(product["stores"][store])

    return templates.TemplateResponse(
        request=request,
        name="product.html",
        context={
            "store": store,
            "store_meta": store_meta,
            "product": merged,
            "user": get_current_user(request),
            "cart_count": cart_count(store),
            "wishlist_count": len(WISHLISTS[store]),
            "in_wishlist": product_id in WISHLISTS[store],
        },
    )


@app.get("/api/{store}/check-pincode")
async def check_pincode(store: str, pincode: str, product_id: str):
    validate_store(store)
    product = PRODUCTS_BY_ID.get(product_id)
    if not product or store not in product["stores"]:
        return JSONResponse({"deliverable": False, "message": "Product not found."}, status_code=404)

    pin = pincode.strip()
    base_days = product["stores"][store]["delivery_days"]
    if pin in PINCODES:
        info = PINCODES[pin]
        if not info["deliverable"]:
            return {"deliverable": False, "message": f"Sorry, delivery is not available to {pin}."}
        days = base_days + info["extra_days"]
        return {
            "deliverable": True,
            "message": f"Deliverable to {info['city']} ({pin}) in {days} day(s).",
        }
    if pin.isdigit() and len(pin) == 6:
        return {"deliverable": True, "message": f"Deliverable to {pin} in {base_days + 2} day(s)."}
    return {"deliverable": False, "message": "Please enter a valid 6-digit Indian pincode."}


# ==============================================================================
# CART & WISHLIST ROUTES
# ==============================================================================
@app.post("/{store}/cart/add")
async def add_to_cart(
    store: str,
    product_id: str = Form(...),
    variant: str = Form(...),
    qty: int = Form(1),
):
    validate_store(store)
    product = PRODUCTS_BY_ID.get(product_id)
    if not product or store not in product["stores"]:
        raise HTTPException(status_code=404, detail="Product not found.")

    s_info = product["stores"][store]
    if not s_info["in_stock"]:
        raise HTTPException(status_code=400, detail="Product is out of stock.")

    # Compute variant-adjusted price
    price_delta = 0
    for v in product["variants"]:
        if v["label"] == variant:
            if not v["in_stock"]:
                raise HTTPException(status_code=400, detail=f"Variant '{variant}' is out of stock.")
            price_delta = v["price_delta"]
            break

    unit_price = s_info["price_inr"] + price_delta

    # Merge if same product + variant already in cart
    for item in CARTS[store]:
        if item["product_id"] == product_id and item["variant"] == variant:
            item["qty"] += max(1, qty)
            return RedirectResponse(url=f"/{store}/cart", status_code=303)

    CARTS[store].append({
        "product_id": product_id,
        "title": product["title"],
        "image_url": product["image_url"],
        "variant": variant,
        "qty": max(1, qty),
        "unit_price": unit_price,
    })
    return RedirectResponse(url=f"/{store}/cart", status_code=303)


@app.post("/{store}/cart/remove")
async def remove_from_cart(store: str, product_id: str = Form(...), variant: str = Form(...)):
    validate_store(store)
    CARTS[store] = [
        i for i in CARTS[store]
        if not (i["product_id"] == product_id and i["variant"] == variant)
    ]
    return RedirectResponse(url=f"/{store}/cart", status_code=303)


@app.post("/{store}/wishlist/add")
async def add_to_wishlist(request: Request, store: str, product_id: str = Form(...)):
    validate_store(store)
    if not get_current_user(request):
        return RedirectResponse(url=f"/{store}/login?next=/{store}/product/{product_id}", status_code=303)
    if product_id not in WISHLISTS[store]:
        WISHLISTS[store].append(product_id)
    return RedirectResponse(url=f"/{store}/product/{product_id}?wishlisted=1", status_code=303)


@app.get("/{store}/cart", response_class=HTMLResponse)
async def view_cart(request: Request, store: str):
    store_meta = validate_store(store)
    totals = compute_cart_totals(store)
    return templates.TemplateResponse(
        request=request,
        name="cart.html",
        context={
            "store": store,
            "store_meta": store_meta,
            "cart_items": CARTS[store],
            "totals": totals,
            "user": get_current_user(request),
            "cart_count": cart_count(store),
            "wishlist_count": len(WISHLISTS[store]),
        },
    )


# ==============================================================================
# CHECKOUT (HARD-STOP TARGET FOR POLICY PROXY — LOGIN REQUIRED)
# ==============================================================================
@app.get("/{store}/checkout", response_class=HTMLResponse)
async def checkout_page(request: Request, store: str, coupon: str = ""):
    store_meta = validate_store(store)
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url=f"/{store}/login?next={request.url.path}", status_code=303)

    totals = compute_cart_totals(store, coupon)
    return templates.TemplateResponse(
        request=request,
        name="checkout.html",
        context={
            "store": store,
            "store_meta": store_meta,
            "cart_items": CARTS[store],
            "totals": totals,
            "user": user,
            "cart_count": cart_count(store),
            "wishlist_count": len(WISHLISTS[store]),
        },
    )


@app.post("/{store}/checkout/place-order")
async def place_order(
    request: Request,
    store: str,
    address: str = Form("42 Anna Nagar, Madurai, TN 625001"),
    payment_method: str = Form("UPI"),
    coupon: str = Form(""),
):
    validate_store(store)
    if not get_current_user(request):
        return RedirectResponse(url=f"/{store}/login?next=/{store}/checkout", status_code=303)
    if not CARTS[store]:
        return RedirectResponse(url=f"/{store}/cart", status_code=303)

    totals = compute_cart_totals(store, coupon)
    order_id = f"ORD-{store[:2].upper()}-{uuid.uuid4().hex[:5].upper()}"
    new_order = {
        "order_id": order_id,
        "date": datetime.now().strftime("%Y-%m-%d"),
        "status": "Confirmed (Processing)",
        "returnable": False,
        "cancellable": True,
        "items": deepcopy(CARTS[store]),
        "total_inr": totals["total"],
        "address": address,
        "payment_method": payment_method,
        "tracking_note": f"Order placed via {payment_method} — Preparing for dispatch",
    }
    ORDERS[store].insert(0, new_order)
    CARTS[store] = []
    return RedirectResponse(url=f"/{store}/orders?placed={order_id}", status_code=303)


# ==============================================================================
# ORDERS, TRACKING, CANCELLATION & RETURNS (LOGIN REQUIRED)
# ==============================================================================
@app.get("/{store}/orders", response_class=HTMLResponse)
async def view_orders(request: Request, store: str, placed: str = "", msg: str = ""):
    store_meta = validate_store(store)
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url=f"/{store}/login?next={request.url.path}", status_code=303)

    return templates.TemplateResponse(
        request=request,
        name="orders.html",
        context={
            "store": store,
            "store_meta": store_meta,
            "orders": ORDERS[store],
            "placed": placed,
            "msg": msg,
            "user": user,
            "cart_count": cart_count(store),
            "wishlist_count": len(WISHLISTS[store]),
        },
    )


@app.post("/{store}/orders/{order_id}/cancel")
async def cancel_order(request: Request, store: str, order_id: str):
    validate_store(store)
    if not get_current_user(request):
        return RedirectResponse(url=f"/{store}/login?next=/{store}/orders", status_code=303)

    for o in ORDERS[store]:
        if o["order_id"] == order_id and o["cancellable"]:
            o["status"] = "Cancelled"
            o["cancellable"] = False
            o["tracking_note"] = "Order cancelled before dispatch. Refund initiated."
            break
    return RedirectResponse(url=f"/{store}/orders?msg=Cancelled+{order_id}", status_code=303)


@app.post("/{store}/orders/{order_id}/return")
async def return_order(request: Request, store: str, order_id: str, reason: str = Form("Size/Fit Issue")):
    validate_store(store)
    if not get_current_user(request):
        return RedirectResponse(url=f"/{store}/login?next=/{store}/orders", status_code=303)

    for o in ORDERS[store]:
        if o["order_id"] == order_id and o["returnable"]:
            o["status"] = f"Return Requested ({reason})"
            o["returnable"] = False
            o["tracking_note"] = f"Pickup scheduled for tomorrow. Reason: {reason}"
            break
    return RedirectResponse(url=f"/{store}/orders?msg=Return+initiated+for+{order_id}", status_code=303)