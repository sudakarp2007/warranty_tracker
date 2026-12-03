
import mysql.connector

def connect_database():
    try:
        con = mysql.connector.connect(
            host="localhost",
            user="root",
            password="Sudakar@2007",
            database="warranty_tracker_multi_user"
        )

        if con.is_connected():
            print("Database Connected Successfully!")
            return con

    except mysql.connector.Error as e:
        print("Database Connection Error:", e)
        return None


con = connect_database()

if con:
    con.close()
