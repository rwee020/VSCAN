from dotenv import load_dotenv
import os
import psycopg

load_dotenv()

print("DB_HOST =", os.getenv("DB_HOST"))
print("開始連線資料庫...")

conn = psycopg.connect(
    dbname=os.getenv("DB_NAME"),
    user=os.getenv("DB_USER"),
    password=os.getenv("DB_PASSWORD"),
    host=os.getenv("DB_HOST"),
    port=os.getenv("DB_PORT"),
    connect_timeout=5
)

print("資料庫連線成功")

conn.close()