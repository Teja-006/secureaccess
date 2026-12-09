
from app.database import mongo

try:
    # Initialize using your existing database configuration
    db = mongo.connect_db()
    client = mongo._client

    # Verify MongoDB connection
    ping = client.admin.command("ping")
    server = client.admin.command("hello")

    print("\n========== SECUREACCESS MONGODB ==========")
    print("Status          : CONNECTED")
    print("Database        :", db.name)
    print("MongoDB Server  :", client.address)
    print("Cluster Hosts   :", server.get("hosts", "Not available"))
    print("Replica Set     :", server.get("setName", "Not available"))
    print("Ping            :", ping)
    print("Collections     :", db.list_collection_names())
    print("==========================================\n")

except Exception as e:
    print("\nMONGODB CONNECTION FAILED")
    print("Error:", str(e))

finally:
    mongo.close_db()
