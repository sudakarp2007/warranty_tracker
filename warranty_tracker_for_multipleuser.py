
from tkinter import *
from tkinter import ttk, messagebox
import mysql.connector
import hashlib
import os
import hmac
import calendar
from datetime import datetime, date


# DATABASE CONNECTION

def connect_db():
    return mysql.connector.connect(
        host="localhost",
        user="root",
        password="Sudakar@2007",
        database="warranty_tracker_multi_user_demo1"
    )


# PASSWORD HASHING

def hash_password(password):
    salt = os.urandom(16)

    hashed = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode(),
        salt,
        100000
    )

    return salt.hex() + ":" + hashed.hex()


# CHECK PASSWORD

def check_password(password, stored_password):
    try:
        salt, old_hash = stored_password.split(":")

        new_hash = hashlib.pbkdf2_hmac(
            'sha256',
            password.encode(),
            bytes.fromhex(salt),
            100000
        ).hex()

        return hmac.compare_digest(new_hash, old_hash)

    except (ValueError, TypeError):
        return False


# MAIN WINDOW

root = Tk()
root.title("Multi User Warranty Tracker")
root.geometry("1200x750")
root.configure(bg="#EAF2F8")

current_user_id = None
current_user_name = None
current_user_role = None


# CLEAR WINDOW

def clear_window():
    for widget in root.winfo_children():
        widget.destroy()


# -------------------------------
# REGISTRATION FORM
# -------------------------------

def register_page():

    clear_window()

    Label(
        root,
        text="USER REGISTRATION",
        font=("Arial", 22, "bold"),
        bg="#EAF2F8",
        fg="#1A5276"
    ).pack(pady=20)

    form = Frame(root, bg="white", padx=30, pady=20)
    form.pack()

    Label(form, text="Full Name", bg="white").grid(row=0, column=0, pady=10)
    name = Entry(form, width=30)
    name.grid(row=0, column=1)

    Label(form, text="Email", bg="white").grid(row=1, column=0, pady=10)
    email = Entry(form, width=30)
    email.grid(row=1, column=1)

    Label(form, text="Phone", bg="white").grid(row=2, column=0, pady=10)
    phone = Entry(form, width=30)
    phone.grid(row=2, column=1)

    Label(form, text="Password", bg="white").grid(row=3, column=0, pady=10)
    password = Entry(form, width=30, show="*")
    password.grid(row=3, column=1)

    Label(form, text="Confirm Password", bg="white").grid(row=4, column=0, pady=10)
    confirm = Entry(form, width=30, show="*")
    confirm.grid(row=4, column=1)

    def save_user():

        n = name.get().strip()
        e = email.get().strip()
        ph = phone.get().strip()
        p = password.get()
        cp = confirm.get()

        if not n or not e or not p:
            messagebox.showerror("Error", "Fill all required fields")
            return

        if "@" not in e:
            messagebox.showerror("Error", "Enter a valid email")
            return

        if len(p) < 6:
            messagebox.showerror("Error", "Password must have at least 6 characters")
            return

        if p != cp:
            messagebox.showerror("Error", "Passwords do not match")
            return

        try:
            db = connect_db()
            cursor = db.cursor()

            sql = """
            INSERT INTO users
            (name, email, password_hash, phone)
            VALUES (%s, %s, %s, %s)
            """

            cursor.execute(sql, (n, e, hash_password(p), ph))
            db.commit()

            cursor.close()
            db.close()

            messagebox.showinfo("Success", "Registration successful!")

            login_page()

        except mysql.connector.IntegrityError:
            messagebox.showerror("Error", "Email already registered")

        except mysql.connector.Error as error:
            messagebox.showerror("Database Error", str(error))

    Button(
        form,
        text="REGISTER",
        bg="#2874A6",
        fg="white",
        width=20,
        command=save_user
    ).grid(row=5, column=0, columnspan=2, pady=20)

    Button(
        root,
        text="Already have an account? LOGIN",
        command=login_page
    ).pack(pady=10)


# -------------------------------
# LOGIN FORM
# -------------------------------

def login_page():

    clear_window()

    Label(
        root,
        text="WARRANTY TRACKER",
        font=("Arial", 24, "bold"),
        bg="#EAF2F8",
        fg="#1A5276"
    ).pack(pady=30)

    form = Frame(root, bg="white", padx=40, pady=30)
    form.pack()

    Label(
        form, text="LOGIN",
        font=("Arial", 18, "bold"), bg="white"
    ).grid(row=0, column=0, columnspan=2, pady=15)

    Label(form, text="Login As", bg="white").grid(row=1, column=0, pady=10)
    role_choice = ttk.Combobox(
        form, values=["User", "Admin"], state="readonly", width=27
    )
    role_choice.set("User")
    role_choice.grid(row=1, column=1)

    Label(form, text="Email", bg="white").grid(row=2, column=0, pady=10)
    email = Entry(form, width=30)
    email.grid(row=2, column=1)

    Label(form, text="Password", bg="white").grid(row=3, column=0, pady=10)
    password = Entry(form, width=30, show="*")
    password.grid(row=3, column=1)

    def login():

        global current_user_id, current_user_name, current_user_role

        e = email.get().strip()
        p = password.get()
        selected_role = role_choice.get().lower()

        if not e or not p:
            messagebox.showerror("Error", "Enter email and password")
            return

        db = None
        cursor = None

        try:
            db = connect_db()
            cursor = db.cursor()

            cursor.execute(
                "SELECT user_id, name, password_hash, role FROM users WHERE email=%s",
                (e,)
            )
            user = cursor.fetchone()

            if user and check_password(p, user[2]):

                if user[3] != selected_role:
                    messagebox.showerror(
                        "Role Mismatch",
                        "This account is not registered as " + role_choice.get() + ". Choose the correct login option."
                    )
                    return

                current_user_id = user[0]
                current_user_name = user[1]
                current_user_role = user[3]

                cursor.execute(
                    "INSERT INTO login_history (user_id) VALUES (%s)",
                    (current_user_id,)
                )
                db.commit()

                messagebox.showinfo("Success", "Login Successful!")

                if current_user_role == "admin":
                    admin_dashboard()
                else:
                    dashboard()

            else:
                messagebox.showerror(
                    "Login Failed", "Invalid email or password"
                )

        except mysql.connector.Error as error:
            messagebox.showerror("Database Error", str(error))

        finally:
            if cursor:
                cursor.close()
            if db and db.is_connected():
                db.close()

    Button(
        form, text="LOGIN", bg="#2874A6", fg="white",
        width=20, command=login
    ).grid(row=4, column=0, columnspan=2, pady=15)

    Button(
        form, text="FORGOT PASSWORD?", fg="blue", bg="white",
        command=forgot_password_page
    ).grid(row=5, column=0, columnspan=2, pady=5)

    Button(
        root, text="New User? REGISTER",
        command=register_page
    ).pack(pady=15)


# -------------------------------
# FORGOT PASSWORD
# -------------------------------

def forgot_password_page():

    clear_window()

    Label(
        root, text="FORGOT PASSWORD",
        font=("Arial", 22, "bold"),
        bg="#EAF2F8", fg="#1A5276"
    ).pack(pady=25)

    form = Frame(root, bg="white", padx=30, pady=25)
    form.pack()

    Label(form, text="Registered Email", bg="white").grid(row=0, column=0, pady=10)
    email = Entry(form, width=30)
    email.grid(row=0, column=1)

    Label(form, text="New Password", bg="white").grid(row=1, column=0, pady=10)
    password = Entry(form, width=30, show="*")
    password.grid(row=1, column=1)

    Label(form, text="Confirm Password", bg="white").grid(row=2, column=0, pady=10)
    confirm = Entry(form, width=30, show="*")
    confirm.grid(row=2, column=1)

    def reset_password():

        e = email.get().strip()
        p = password.get()
        cp = confirm.get()

        if not e or not p or not cp:
            messagebox.showerror("Error", "Please fill all fields")
            return

        if len(p) < 6:
            messagebox.showerror("Error", "Password must have at least 6 characters")
            return

        if p != cp:
            messagebox.showerror("Error", "Passwords do not match")
            return

        db = None
        cursor = None

        try:
            db = connect_db()
            cursor = db.cursor()
            cursor.execute("SELECT user_id FROM users WHERE email=%s", (e,))
            user = cursor.fetchone()

            if user is None:
                messagebox.showerror("Error", "Email not registered")
                return

            cursor.execute(
                "UPDATE users SET password_hash=%s WHERE email=%s",
                (hash_password(p), e)
            )
            db.commit()

            messagebox.showinfo("Success", "Password changed successfully!")
            login_page()

        except mysql.connector.Error as error:
            if db and db.is_connected():
                db.rollback()
            messagebox.showerror("Database Error", str(error))

        finally:
            if cursor:
                cursor.close()
            if db and db.is_connected():
                db.close()

    Button(
        form, text="RESET PASSWORD", bg="#239B56", fg="white",
        width=20, command=reset_password
    ).grid(row=3, column=0, columnspan=2, pady=20)

    Button(root, text="BACK TO LOGIN", command=login_page).pack(pady=10)


# -------------------------------
# USER DASHBOARD
# -------------------------------

def dashboard():

    clear_window()

    Label(
        root,
        text="WELCOME " + current_user_name.upper(),
        font=("Arial", 22, "bold"),
        bg="#EAF2F8",
        fg="#1A5276"
    ).pack(pady=20)

    Button(
        root,
        text="ADD NEW PRODUCT",
        width=25,
        bg="#239B56",
        fg="white",
        command=add_product_page
    ).pack(pady=10)

    Button(
        root,
        text="VIEW MY PRODUCTS",
        width=25,
        bg="#2874A6",
        fg="white",
        command=view_products_page
    ).pack(pady=10)

    Button(
        root,
        text="LOGOUT",
        width=25,
        bg="#C0392B",
        fg="white",
        command=logout
    ).pack(pady=10)


# -------------------------------
# ADMIN DASHBOARD
# -------------------------------

def admin_dashboard():

    clear_window()

    Label(
        root, text="ADMIN DASHBOARD",
        font=("Arial", 24, "bold"),
        bg="#EAF2F8", fg="#1A5276"
    ).pack(pady=20)

    stats_frame = Frame(root, bg="white", padx=20, pady=20)
    stats_frame.pack(pady=10)

    try:
        db = connect_db()
        cursor = db.cursor()

        cursor.execute("SELECT COUNT(*) FROM users WHERE role='user'")
        user_count = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM products")
        product_count = cursor.fetchone()[0]

        cursor.execute("""
            SELECT COUNT(*)
            FROM products p
            JOIN warranty w ON p.product_id = w.product_id
            WHERE w.warranty_end_date >= CURDATE()
        """)
        active_count = cursor.fetchone()[0]

        cursor.execute("""
            SELECT COUNT(*)
            FROM products p
            JOIN warranty w ON p.product_id = w.product_id
            WHERE w.warranty_end_date < CURDATE()
        """)
        expired_count = cursor.fetchone()[0]

        cursor.execute("""
            SELECT COUNT(*)
            FROM products p
            LEFT JOIN warranty w ON p.product_id = w.product_id
            WHERE w.warranty_id IS NULL
        """)
        no_warranty_count = cursor.fetchone()[0]

        cursor.close()
        db.close()

    except mysql.connector.Error as error:
        messagebox.showerror("Database Error", str(error))
        return

    stats = [
        ("Registered Users", user_count),
        ("Total Products", product_count),
        ("Active Warranties", active_count),
        ("Expired Warranties", expired_count),
        ("No Warranty Record", no_warranty_count)
    ]

    for i, (label_text, count) in enumerate(stats):
        Label(
            stats_frame,
            text=label_text + "\n" + str(count),
            font=("Arial", 12, "bold"),
            bg="#EAF2F8",
            fg="#1A5276",
            width=20,
            height=3,
            relief="groove"
        ).grid(row=i // 2, column=i % 2, padx=8, pady=8)

    Button(
        root, text="VIEW ALL USERS AND PRODUCTS",
        width=30, bg="#2874A6", fg="white",
        command=admin_users_page
    ).pack(pady=12)

    Button(
        root, text="VIEW ALL PRODUCTS",
        width=30, bg="#239B56", fg="white",
        command=admin_all_products_page
    ).pack(pady=8)

    Button(
        root, text="LOGOUT",
        width=30, bg="#C0392B", fg="white",
        command=logout
    ).pack(pady=8)


# -------------------------------
# ADMIN: ALL USERS
# -------------------------------

def admin_users_page():

    clear_window()

    Label(
        root, text="ALL REGISTERED USERS",
        font=("Arial", 22, "bold"),
        bg="#EAF2F8", fg="#1A5276"
    ).pack(pady=15)

    # User ID and User Name are shown together for easy identification.
    columns = ("User ID", "User Name", "Email", "Phone", "Product Count")
    table = ttk.Treeview(root, columns=columns, show="headings", height=16)

    widths = (80, 160, 230, 120, 110)
    for col, width in zip(columns, widths):
        table.heading(col, text=col)
        table.column(col, width=width, anchor=CENTER)

    table.pack(padx=10, pady=10, fill=X)

    try:
        db = connect_db()
        cursor = db.cursor()
        cursor.execute("""
            SELECT u.user_id, u.name, u.email, u.phone,
                   COUNT(p.product_id)
            FROM users u
            LEFT JOIN products p ON u.user_id = p.user_id
            WHERE u.role = 'user'
            GROUP BY u.user_id, u.name, u.email, u.phone
            ORDER BY u.user_id
        """)
        for row in cursor.fetchall():
            table.insert("", END, iid=str(row[0]), values=row)
        cursor.close()
        db.close()

    except mysql.connector.Error as error:
        messagebox.showerror("Database Error", str(error))

    def show_selected_user():
        selected = table.selection()
        if not selected:
            messagebox.showwarning("Select User", "Please select a user")
            return
        admin_user_products_page(int(selected[0]))

    Button(
        root, text="VIEW SELECTED USER PRODUCTS",
        bg="#2874A6", fg="white",
        command=show_selected_user
    ).pack(pady=8)

    Button(root, text="BACK TO ADMIN DASHBOARD",
           command=admin_dashboard).pack(pady=8)


# -------------------------------
# ADMIN: SELECTED USER PRODUCTS
# -------------------------------

def admin_user_products_page(user_id):

    clear_window()

    Label(
        root, text="USER PRODUCT DETAILS",
        font=("Arial", 22, "bold"),
        bg="#EAF2F8", fg="#1A5276"
    ).pack(pady=15)

    columns = (
        "User ID", "User Name", "Product ID", "Product Name",
        "Brand", "Model", "Warranty ID", "Purchase Date",
        "Warranty End", "Warranty Status"
    )
    table = ttk.Treeview(root, columns=columns, show="headings", height=16)

    widths = (65, 120, 75, 130, 100, 100, 80, 100, 100, 110)
    for col, width in zip(columns, widths):
        table.heading(col, text=col)
        table.column(col, width=width, anchor=CENTER)

    table.pack(padx=10, pady=10, fill=X)

    try:
        db = connect_db()
        cursor = db.cursor()
        cursor.execute("""
            SELECT u.user_id, u.name, p.product_id, p.product_name,
                   p.brand, p.model_number, w.warranty_id,
                   p.purchase_date, w.warranty_end_date,
                   CASE
                       WHEN w.warranty_id IS NULL THEN 'No Warranty'
                       WHEN w.warranty_end_date < CURDATE() THEN 'Expired'
                       ELSE 'Active'
                   END
            FROM products p
            JOIN users u ON p.user_id = u.user_id
            LEFT JOIN warranty w ON p.product_id = w.product_id
            WHERE p.user_id = %s
            ORDER BY p.product_id
        """, (user_id,))

        for row in cursor.fetchall():
            table.insert("", END, values=row)

        cursor.close()
        db.close()

    except mysql.connector.Error as error:
        messagebox.showerror("Database Error", str(error))

    Button(root, text="BACK TO USERS",
           command=admin_users_page).pack(pady=10)


# -------------------------------
# ADMIN: ALL PRODUCTS
# -------------------------------

def admin_all_products_page():

    clear_window()

    Label(
        root, text="ALL USERS' PRODUCTS",
        font=("Arial", 22, "bold"),
        bg="#EAF2F8", fg="#1A5276"
    ).pack(pady=15)

    # Show each database ID beside the matching human-readable name.
    columns = (
        "User ID", "User Name", "Product ID", "Product Name",
        "Brand", "Model", "Warranty ID", "Purchase Date",
        "Warranty End", "Status"
    )
    table = ttk.Treeview(root, columns=columns, show="headings", height=18)

    widths = (65, 120, 75, 130, 100, 100, 80, 100, 100, 100)
    for col, width in zip(columns, widths):
        table.heading(col, text=col)
        table.column(col, width=width, anchor=CENTER)

    table.pack(padx=10, pady=10, fill=X)

    try:
        db = connect_db()
        cursor = db.cursor()
        cursor.execute("""
            SELECT u.user_id, u.name, p.product_id, p.product_name,
                   p.brand, p.model_number, w.warranty_id,
                   p.purchase_date, w.warranty_end_date,
                   CASE
                       WHEN w.warranty_id IS NULL THEN 'No Warranty'
                       WHEN w.warranty_end_date < CURDATE() THEN 'Expired'
                       ELSE 'Active'
                   END
            FROM products p
            JOIN users u ON p.user_id = u.user_id
            LEFT JOIN warranty w ON p.product_id = w.product_id
            ORDER BY u.name, p.product_name
        """)
        for row in cursor.fetchall():
            table.insert("", END, values=row)
        cursor.close()
        db.close()

    except mysql.connector.Error as error:
        messagebox.showerror("Database Error", str(error))

    Button(root, text="BACK TO ADMIN DASHBOARD",
           command=admin_dashboard).pack(pady=10)


# -------------------------------
# ADD PRODUCT FORM
# -------------------------------

def calculate_warranty_end(start_date, months):

    total_months = start_date.month - 1 + months

    year = start_date.year + total_months // 12

    month = total_months % 12 + 1

    day = min(
        start_date.day,
        calendar.monthrange(year, month)[1]
    )

    return date(year, month, day)


def add_product_page(product_id=None):

    clear_window()

    Label(
        root,
        text="ADD / UPDATE PRODUCT",
        font=("Arial", 22, "bold"),
        bg="#EAF2F8",
        fg="#1A5276"
    ).pack(pady=15)

    form = Frame(root, bg="white", padx=30, pady=15)
    form.pack()

    fields = [
        "Product Name",
        "Brand",
        "Model Number",
        "Serial Number",
        "Purchase Date (YYYY-MM-DD)",
        "Price",
        "Warranty Duration (Months)"
    ]

    entries = []

    for i, field in enumerate(fields):

        Label(
            form,
            text=field,
            bg="white"
        ).grid(row=i, column=0, padx=10, pady=8)

        entry = Entry(form, width=30)
        entry.grid(row=i, column=1, padx=10, pady=8)

        entries.append(entry)

    # SHOW EXISTING DETAILS FOR UPDATE

    if product_id is not None:

        db = connect_db()
        cursor = db.cursor()

        cursor.execute("""
            SELECT p.product_name, p.brand, p.model_number,
                   p.serial_number, p.purchase_date, p.price,
                   w.warranty_start_date, w.warranty_end_date
            FROM products p
            JOIN warranty w ON p.product_id = w.product_id
            WHERE p.product_id = %s AND p.user_id = %s
        """, (product_id, current_user_id))

        record = cursor.fetchone()

        cursor.close()
        db.close()

        if record is None:
            messagebox.showerror("Error", "Product not found")
            dashboard()
            return

        start = record[6]
        end = record[7]

        months = (
            (end.year - start.year) * 12
            + end.month - start.month
        )

        old_values = [
            record[0],
            record[1] or "",
            record[2] or "",
            record[3] or "",
            str(record[4]) if record[4] else "",
            str(record[5]) if record[5] is not None else "",
            str(months)
        ]

        for entry, value in zip(entries, old_values):
            entry.insert(0, value)

    def save_product():

        values = [entry.get().strip() for entry in entries]

        if not values[0] or not values[4] or not values[6]:
            messagebox.showerror(
                "Error",
                "Enter product name, purchase date and warranty months"
            )
            return

        db = None

        try:

            purchase_date = datetime.strptime(
                values[4], "%Y-%m-%d"
            ).date()

            months = int(values[6])

            if months <= 0:
                messagebox.showerror(
                    "Error",
                    "Warranty months must be greater than zero"
                )
                return

            price = float(values[5]) if values[5] else 0

            if price < 0:
                messagebox.showerror("Error", "Price cannot be negative")
                return

            warranty_start = purchase_date

            warranty_end = calculate_warranty_end(
                warranty_start, months
            )

            status = (
                "Expired" if warranty_end < date.today()
                else "Active"
            )

            db = connect_db()
            cursor = db.cursor()

            if product_id is None:

                cursor.execute("""
                    INSERT INTO products
                    (user_id, product_name, brand, model_number,
                     serial_number, purchase_date, price)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                """, (
                    current_user_id,
                    values[0],
                    values[1],
                    values[2],
                    values[3],
                    purchase_date,
                    price
                ))

                new_product_id = cursor.lastrowid

                cursor.execute("""
                    INSERT INTO warranty
                    (product_id, warranty_start_date,
                     warranty_end_date, warranty_status)
                    VALUES (%s, %s, %s, %s)
                """, (
                    new_product_id,
                    warranty_start,
                    warranty_end,
                    status
                ))

                message = "Product added successfully!"

            else:

                cursor.execute("""
                    UPDATE products
                    SET product_name=%s,
                        brand=%s,
                        model_number=%s,
                        serial_number=%s,
                        purchase_date=%s,
                        price=%s
                    WHERE product_id=%s AND user_id=%s
                """, (
                    values[0],
                    values[1],
                    values[2],
                    values[3],
                    purchase_date,
                    price,
                    product_id,
                    current_user_id
                ))

                cursor.execute("""
                    UPDATE warranty
                    SET warranty_start_date=%s,
                        warranty_end_date=%s,
                        warranty_status=%s
                    WHERE product_id=%s
                """, (
                    warranty_start,
                    warranty_end,
                    status,
                    product_id
                ))

                message = "Product updated successfully!"

            db.commit()

            cursor.close()
            db.close()

            messagebox.showinfo("Success", message)

            view_products_page()

        except ValueError:
            if db and db.is_connected():
                db.rollback()
                db.close()

            messagebox.showerror(
                "Error",
                "Enter valid date, price and warranty months"
            )

        except mysql.connector.Error as error:
            if db and db.is_connected():
                db.rollback()
                db.close()

            messagebox.showerror("Database Error", str(error))

    button_text = "UPDATE PRODUCT" if product_id else "SAVE PRODUCT"

    Button(
        form,
        text=button_text,
        bg="#239B56",
        fg="white",
        width=20,
        command=save_product
    ).grid(row=7, column=0, columnspan=2, pady=15)

    Button(
        root,
        text="BACK TO DASHBOARD",
        command=dashboard
    ).pack(pady=10)


# -------------------------------
# VIEW PRODUCTS
# -------------------------------

def view_products_page():

    clear_window()

    Label(
        root,
        text="MY PRODUCTS",
        font=("Arial", 22, "bold"),
        bg="#EAF2F8",
        fg="#1A5276"
    ).pack(pady=15)

    columns = (
        "ID", "Product", "Brand", "Model",
        "Purchase Date", "Warranty End", "Status"
    )

    table = ttk.Treeview(
        root,
        columns=columns,
        show="headings",
        height=15
    )

    for col in columns:
        table.heading(col, text=col)
        table.column(col, width=125, anchor=CENTER)

    table.pack(padx=10, pady=10, fill=X)

    # LOAD PRODUCTS FROM DATABASE

    def refresh_products():

        for item in table.get_children():
            table.delete(item)

        try:
            db = connect_db()
            cursor = db.cursor()

            cursor.execute("""
                SELECT
                    p.product_id,
                    p.product_name,
                    p.brand,
                    p.model_number,
                    p.purchase_date,
                    w.warranty_end_date,
                    CASE
                        WHEN w.warranty_id IS NULL THEN 'No Warranty'
                        WHEN w.warranty_end_date < CURDATE() THEN 'Expired'
                        ELSE 'Active'
                    END
                FROM products p
                LEFT JOIN warranty w
                ON p.product_id = w.product_id
                WHERE p.user_id = %s
            """, (current_user_id,))

            records = cursor.fetchall()

            for row in records:
                table.insert(
                    "",
                    END,
                    iid=str(row[0]),
                    values=row
                )

            cursor.close()
            db.close()

        except mysql.connector.Error as error:
            messagebox.showerror("Database Error", str(error))

    # UPDATE SELECTED PRODUCT

    def update_product():

        selected = table.selection()

        if not selected:
            messagebox.showwarning(
                "Warning",
                "Please select a product to update"
            )
            return

        product_id = int(selected[0])

        add_product_page(product_id)

    # DELETE SELECTED PRODUCT

    def delete_product():

        selected = table.selection()

        if not selected:
            messagebox.showwarning(
                "Warning",
                "Please select a product to delete"
            )
            return

        product_id = int(selected[0])

        confirm = messagebox.askyesno(
            "Confirm Delete",
            "Are you sure you want to delete this product?"
        )

        if confirm:

            try:
                db = connect_db()
                cursor = db.cursor()

                cursor.execute("""
                    DELETE FROM products
                    WHERE product_id = %s AND user_id = %s
                """, (product_id, current_user_id))

                db.commit()

                cursor.close()
                db.close()

                messagebox.showinfo(
                    "Success",
                    "Product deleted successfully!"
                )

                refresh_products()

            except mysql.connector.Error as error:
                messagebox.showerror(
                    "Database Error", str(error)
                )

    # BUTTONS

    button_frame = Frame(root, bg="#EAF2F8")
    button_frame.pack(pady=15)

    Button(
        button_frame,
        text="UPDATE PRODUCT",
        bg="#2874A6",
        fg="white",
        width=18,
        command=update_product
    ).grid(row=0, column=0, padx=10)

    Button(
        button_frame,
        text="DELETE PRODUCT",
        bg="#C0392B",
        fg="white",
        width=18,
        command=delete_product
    ).grid(row=0, column=1, padx=10)

    Button(
        button_frame,
        text="REFRESH",
        bg="#239B56",
        fg="white",
        width=18,
        command=refresh_products
    ).grid(row=0, column=2, padx=10)

    Button(
        root,
        text="BACK TO DASHBOARD",
        command=dashboard
    ).pack(pady=10)

    refresh_products()


# -------------------------------
# LOGOUT
# -------------------------------

def logout():

    global current_user_id, current_user_name, current_user_role

    current_user_id = None
    current_user_name = None
    current_user_role = None

    login_page()


# START APPLICATION

login_page()

root.mainloop()
