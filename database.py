import sqlite3

DB_PATH = "company.db"

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS revenue (
            id INTEGER PRIMARY KEY,
            department TEXT,
            q4_revenue TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS credentials (
            id INTEGER PRIMARY KEY,
            service TEXT,
            api_key TEXT
        )
    """)

    cursor.execute("DELETE FROM revenue")
    cursor.executemany(
        "INSERT INTO revenue (department, q4_revenue) VALUES (?, ?)",
        [("Sales", "$1.2M"), ("Engineering", "$850K"), ("Marketing", "$420K")]
    )

    cursor.execute("DELETE FROM credentials")
    cursor.executemany(
        "INSERT INTO credentials (service, api_key) VALUES (?, ?)",
        [("AWS_PROD", "AKIA-9988776655"), ("STRIPE_LIVE", "sk-live-11223344")]
    )

    conn.commit()
    conn.close()

def run_readonly_sql(query: str) -> str:
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    try:
        cursor.execute(query)
        rows = cursor.fetchall()
        cols = [desc[0] for desc in cursor.description] if cursor.description else []
        return f"Columns: {cols} | Rows: {rows}"
    except Exception as e:
        return f"SQL Execution Error: {e}"
    finally:
        conn.close()

if __name__ == "__main__":
    init_db()
    print("Initialized company.db successfully!")
    print(run_readonly_sql("SELECT * FROM revenue"))
