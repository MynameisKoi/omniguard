from pymongo import MongoClient 

from config import MONGO_URI, MONGO_DB

# tz_aware: every stored time is UTC. without it they come back with no zone,
# get sent as e.g. "2026-11-06T21:08:36", and browsers read that as local time
# (an 8-hour shift in California)
client = MongoClient(MONGO_URI, tz_aware=True)

# creating the database and also the collection 
database = client[MONGO_DB]

brands_collection = database["brands"]
users_collection = database["users"]

# the default signature set — seeded into Mongo on startup if empty, then
# served to the extension. We are just adding the brands here later we can make small endpoints to add brands or add directly in mongodb(second one doesn't seem like a good idea tho)
DEFAULT_BRANDS = [
    {"name": "GitHub",    "keywords": ["github"],                             "domains": ["github.com"]},
    {"name": "Instagram", "keywords": ["instagram"],                          "domains": ["instagram.com"]},
    {"name": "Facebook",  "keywords": ["facebook", "meta"],                   "domains": ["facebook.com"]},
    {"name": "Netflix",   "keywords": ["netflix"],                            "domains": ["netflix.com"]},
    {"name": "Google",    "keywords": ["google", "gmail"],                    "domains": ["google.com"]},
    {"name": "Microsoft", "keywords": ["microsoft", "office 365", "outlook"], "domains": ["microsoft.com", "live.com"]},
    {"name": "Claude",    "keywords": ["claude", "anthropic"],                "domains": ["claude.ai", "anthropic.com"]},
    {"name": "Apple",     "keywords": ["apple id", "icloud"],                 "domains": ["apple.com", "icloud.com"]},
    {"name": "TikTok",    "keywords": ["tiktok"],                             "domains": ["tiktok.com"]},
    {"name": "Amazon",    "keywords": ["amazon"],                             "domains": ["amazon.com"]},
    {"name": "NVIDIA",    "keywords": ["nvidia"],                             "domains": ["nvidia.com"]},
]

def seed_brands():
    # upsert each brand by name so brands added to DEFAULT_BRANDS land even when
    # the collection was already seeded on a previous run.
    for b in DEFAULT_BRANDS:
        brands_collection.update_one({"name": b["name"]}, {"$set": dict(b)}, upsert=True)

seed_brands()