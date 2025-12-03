import sqlite3

DATABASE = 'database.db'

def show_users():
    try:
        with sqlite3.connect(DATABASE) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT id, username, role FROM users")
            rows = cursor.fetchall()
            if rows:
                print("{:<5} | {:<15} | {:<10}".format("ID", "Username", "Role"))
                print("-" * 35)
                for row in rows:
                    print("{:<5} | {:<15} | {:<10}".format(row[0], row[1], row[2]))
            else:
                print("No users found.")
    except sqlite3.Error as e:
        print(f"Database error: {e}")

show_users()
