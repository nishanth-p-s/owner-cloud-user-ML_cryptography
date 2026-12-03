import sqlite3

def get_tables_from_db(DB_FILEPATH):
    with sqlite3.connect(DB_FILEPATH) as conn:
        cursor = conn.cursor()
        
        # Query the master table for all names of type 'table'
        cursor.execute("SELECT * FROM sqlite_master WHERE type='table';")
        
        tables = cursor.fetchall()
        
        print("**Tables in the database:**")
        for table in tables:
            print(f"- {table[1]}")

        return tables
