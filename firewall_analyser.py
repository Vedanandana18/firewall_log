import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
import mysql.connector
from mysql.connector import Error
from datetime import datetime
import re
from collections import Counter
import hashlib
import csv

# ============== CSV PARSER ==============
def parse_csv_to_text(file_path):
    """Convert CSV file to readable log text format"""
    text_content = "CSV LOG DATA\n" + "="*80 + "\n\n"
    try:
        with open(file_path, 'r', encoding='utf-8') as csvfile:
            reader = csv.reader(csvfile)
            headers = next(reader, None)
            
            if headers:
                text_content += f"Headers: {', '.join(headers)}\n"
                text_content += "-"*80 + "\n\n"
            
            for row_num, row in enumerate(reader, 1):
                if headers:
                    for header, value in zip(headers, row):
                        text_content += f"{header}: {value}\n"
                else:
                    text_content += f"Row {row_num}: {', '.join(row)}\n"
                text_content += "\n"
    except Exception as e:
        text_content += f"Error parsing CSV: {e}"
    
    return text_content

# ============== DATABASE SETUP ==============
class DatabaseManager:
    def __init__(self, host='localhost', user='root', password='', database='log_analyzer'):
        self.host = host
        self.user = user
        self.password = password
        self.database = database
        self.conn = None
    
    def connect(self):
        try:
            self.conn = mysql.connector.connect(
                host=self.host,
                user=self.user,
                password=self.password,
                database=self.database,
                charset='utf8mb4',
                collation='utf8mb4_unicode_ci',
                autocommit=True
            )
            # Set connection charset
            cursor = self.conn.cursor()
            cursor.execute("SET NAMES utf8mb4")
            cursor.execute("SET CHARACTER SET utf8mb4")
            cursor.close()
            return True
        except Error as e:
            messagebox.showerror("Database Error", f"Connection failed: {e}")
            return False
    
    def create_tables(self):
        cursor = self.conn.cursor()
        try:
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    username VARCHAR(50) UNIQUE NOT NULL,
                    password VARCHAR(255) NOT NULL,
                    role VARCHAR(20) NOT NULL
                )
            """)
            
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS logs (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    log_name VARCHAR(100) UNIQUE NOT NULL,
                    content LONGTEXT NOT NULL,
                    uploaded_by VARCHAR(50) NOT NULL,
                    uploaded_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS reports (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    log_id INT NOT NULL,
                    error_count INT,
                    warning_count INT,
                    top_errors LONGTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci,
                    rca LONGTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci,
                    generated_date DATETIME DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY(log_id) REFERENCES logs(id)
                ) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci
            """)
            
            self.conn.commit()
            
            # Insert default users
            cursor.execute("SELECT COUNT(*) FROM users")
            if cursor.fetchone()[0] == 0:
                admin_pass = hashlib.sha256("admin123".encode()).hexdigest()
                user_pass = hashlib.sha256("user123".encode()).hexdigest()
                cursor.execute("INSERT INTO users (username, password, role) VALUES (%s, %s, %s)", 
                             ("admin", admin_pass, "admin"))
                cursor.execute("INSERT INTO users (username, password, role) VALUES (%s, %s, %s)", 
                             ("user", user_pass, "user"))
                self.conn.commit()
        except Error as e:
            messagebox.showerror("Error", f"Table creation failed: {e}")
    
    def verify_user(self, username, password):
        cursor = self.conn.cursor()
        pass_hash = hashlib.sha256(password.encode()).hexdigest()
        cursor.execute("SELECT role FROM users WHERE username=%s AND password=%s", 
                      (username, pass_hash))
        result = cursor.fetchone()
        return result[0] if result else None
    
    def upload_log(self, log_name, content, uploaded_by):
        cursor = self.conn.cursor()
        try:
            cursor.execute("INSERT INTO logs (log_name, content, uploaded_by) VALUES (%s, %s, %s)",
                          (log_name, content, uploaded_by))
            self.conn.commit()
            return True
        except Error as e:
            messagebox.showerror("Error", f"Upload failed: {e}")
            return False
    
    def get_logs(self):
        cursor = self.conn.cursor()
        cursor.execute("SELECT id, log_name, uploaded_by, uploaded_date FROM logs ORDER BY uploaded_date DESC")
        return cursor.fetchall()
    
    def get_log_content(self, log_id):
        cursor = self.conn.cursor()
        cursor.execute("SELECT content FROM logs WHERE id=%s", (log_id,))
        result = cursor.fetchone()
        return result[0] if result else ""
    
    def save_report(self, log_id, error_count, warning_count, top_errors, rca):
        cursor = self.conn.cursor()
        try:
            cursor.execute("INSERT INTO reports (log_id, error_count, warning_count, top_errors, rca) VALUES (%s, %s, %s, %s, %s)",
                          (log_id, error_count, warning_count, top_errors, rca))
            self.conn.commit()
            return True
        except Error as e:
            messagebox.showerror("Error", f"Report save failed: {e}")
            return False
    
    def get_report(self, log_id):
        cursor = self.conn.cursor()
        cursor.execute("SELECT error_count, warning_count, top_errors, rca, generated_date FROM reports WHERE log_id=%s", 
                      (log_id,))
        return cursor.fetchone()
    
    def create_user(self, username, password, role):
        cursor = self.conn.cursor()
        try:
            pass_hash = hashlib.sha256(password.encode()).hexdigest()
            cursor.execute("INSERT INTO users (username, password, role) VALUES (%s, %s, %s)", 
                          (username, pass_hash, role))
            self.conn.commit()
            return True
        except Error as e:
            if "Duplicate" in str(e):
                messagebox.showerror("Error", f"Username '{username}' already exists!")
            else:
                messagebox.showerror("Error", f"Failed to create user: {e}")
            return False
    
    def get_all_users(self):
        cursor = self.conn.cursor()
        cursor.execute("SELECT id, username, role FROM users ORDER BY id")
        return cursor.fetchall()
    
    def delete_user(self, user_id):
        cursor = self.conn.cursor()
        try:
            cursor.execute("DELETE FROM users WHERE id=%s", (user_id,))
            self.conn.commit()
            return True
        except Error as e:
            messagebox.showerror("Error", f"Failed to delete user: {e}")
            return False

# ============== LOG ANALYSIS ==============
class LogAnalyzer:
    @staticmethod
    def analyze(log_content):
        errors = re.findall(r'(?i)(error|exception|failed|critical|fatal)', log_content)
        warnings = re.findall(r'(?i)(warning|warn|deprecated)', log_content)
        
        error_count = len(errors)
        warning_count = len(warnings)
        
        # Extract error messages
        error_lines = [line for line in log_content.split('\n') if re.search(r'(?i)(error|exception)', line)]
        error_msgs = Counter(error_lines[:10])
        top_errors = "\n".join([f"- {msg[:100]}" for msg, count in error_msgs.most_common(5)])
        
        # Generate RCA
        rca = LogAnalyzer.generate_rca(log_content, error_count, warning_count, top_errors)
        
        return error_count, warning_count, top_errors, rca
    
    @staticmethod
    def generate_rca(content, error_count, warning_count, top_errors):
        rca_text = f"ROOT CAUSE ANALYSIS\n{'='*50}\n\n"
        rca_text += f"Total Errors: {error_count}\n"
        rca_text += f"Total Warnings: {warning_count}\n\n"
        
        if error_count == 0:
            rca_text += "Status: ✓ No errors found in logs\n"
        else:
            rca_text += f"Status: ✗ {error_count} error(s) detected\n\n"
            
            if "connection" in content.lower():
                rca_text += "• Database Connection Issue Detected\n"
            if "timeout" in content.lower():
                rca_text += "• Request Timeout Issue Detected\n"
            if "permission" in content.lower() or "denied" in content.lower():
                rca_text += "• Permission/Access Issue Detected\n"
            if "out of memory" in content.lower():
                rca_text += "• Memory Allocation Issue Detected\n"
            if "null" in content.lower():
                rca_text += "• Null Pointer/Invalid Reference Detected\n"
            
            rca_text += "\nTop Errors:\n"
            rca_text += top_errors if top_errors else "No specific errors extracted"
            
            rca_text += "\n\nRecommendations:\n"
            rca_text += "1. Check recent code changes\n"
            rca_text += "2. Verify system resources (CPU, Memory, Disk)\n"
            rca_text += "3. Review database connectivity\n"
            rca_text += "4. Check third-party service status\n"
            rca_text += "5. Review application configuration\n"
        
        return rca_text

# ============== GUI APPLICATION ==============
class LogAnalyzerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Log Analyzer & RCA Tool")
        self.root.geometry("900x700")
        self.root.configure(bg='#f0f0f0')
        
        self.db = DatabaseManager()
        if not self.db.connect():
            self.root.quit()
            return
        
        self.db.create_tables()
        self.current_user = None
        self.current_role = None
        
        self.show_login_page()
    
    def clear_window(self):
        for widget in self.root.winfo_children():
            widget.destroy()
    
    # ============== LOGIN PAGE ==============
    def show_login_page(self):
        self.clear_window()
        
        frame = ttk.Frame(self.root, padding="20")
        frame.pack(expand=True)
        
        ttk.Label(frame, text="Log Analyzer & RCA Tool", font=("Arial", 20, "bold")).pack(pady=20)
        
        ttk.Label(frame, text="Username:").pack(pady=5)
        username_entry = ttk.Entry(frame, width=30)
        username_entry.pack(pady=5)
        
        ttk.Label(frame, text="Password:").pack(pady=5)
        password_entry = ttk.Entry(frame, width=30, show="*")
        password_entry.pack(pady=5)
        
        def login():
            username = username_entry.get()
            password = password_entry.get()
            
            if not username or not password:
                messagebox.showwarning("Input Error", "Please enter username and password")
                return
            
            role = self.db.verify_user(username, password)
            
            if role:
                self.current_user = username
                self.current_role = role
                if role == "admin":
                    self.show_admin_page()
                else:
                    self.show_user_page()
            else:
                messagebox.showerror("Login Failed", "Invalid credentials")
        
        ttk.Button(frame, text="Login", command=login).pack(pady=20)
        ttk.Label(frame, text="Default: admin/admin123 or user/user123", 
                 font=("Arial", 8, "italic")).pack(pady=10)
    
    # ============== ADMIN PAGE ==============
    def show_admin_page(self):
        self.clear_window()
        
        # Header
        header = ttk.Frame(self.root)
        header.pack(fill='x', padx=10, pady=10)
        ttk.Label(header, text=f"Admin Panel - {self.current_user}", font=("Arial", 14, "bold")).pack(side='left')
        ttk.Button(header, text="Logout", command=self.show_login_page).pack(side='right')
        
        # Notebook tabs
        notebook = ttk.Notebook(self.root)
        notebook.pack(fill='both', expand=True, padx=10, pady=10)
        
        # Upload Log Tab
        upload_frame = ttk.Frame(notebook)
        notebook.add(upload_frame, text="Upload Logs")
        
        ttk.Label(upload_frame, text="Log Name:", font=("Arial", 10, "bold")).pack(pady=10)
        log_name_entry = ttk.Entry(upload_frame, width=50)
        log_name_entry.pack(pady=5)
        
        ttk.Label(upload_frame, text="Log Content:", font=("Arial", 10, "bold")).pack(pady=10)
        log_content = scrolledtext.ScrolledText(upload_frame, height=15, width=80)
        log_content.pack(pady=5)
        
        def upload_from_file():
            file_path = filedialog.askopenfilename(filetypes=[("All Supported", "*.txt *.log *.csv"), ("Text files", "*.txt"), ("Log files", "*.log"), ("CSV files", "*.csv")])
            if file_path:
                try:
                    if file_path.endswith('.csv'):
                        content = parse_csv_to_text(file_path)
                    else:
                        with open(file_path, 'r', encoding='utf-8') as f:
                            content = f.read()
                    
                    log_content.delete(1.0, tk.END)
                    log_content.insert(1.0, content)
                except Exception as e:
                    messagebox.showerror("Error", f"Failed to read file: {e}")
        
        def upload_log():
            log_name = log_name_entry.get()
            content = log_content.get(1.0, tk.END)
            
            if not log_name or not content.strip():
                messagebox.showwarning("Input Error", "Please enter log name and content")
                return
            
            if self.db.upload_log(log_name, content, self.current_user):
                messagebox.showinfo("Success", "Log uploaded successfully")
                log_name_entry.delete(0, tk.END)
                log_content.delete(1.0, tk.END)
            else:
                messagebox.showerror("Error", "Failed to upload log")
        
        button_frame = ttk.Frame(upload_frame)
        button_frame.pack(pady=10)
        ttk.Button(button_frame, text="Load from File", command=upload_from_file).pack(side='left', padx=5)
        ttk.Button(button_frame, text="Upload Log", command=upload_log).pack(side='left', padx=5)
        
        # View Logs Tab
        view_frame = ttk.Frame(notebook)
        notebook.add(view_frame, text="View Logs")
        
        log_tree = ttk.Treeview(view_frame, columns=("Name", "By", "Date"), height=20)
        log_tree.heading('#0', text='ID')
        log_tree.heading('Name', text='Log Name')
        log_tree.heading('By', text='Uploaded By')
        log_tree.heading('Date', text='Date')
        
        scrollbar = ttk.Scrollbar(view_frame, orient='vertical', command=log_tree.yview)
        log_tree.configure(yscroll=scrollbar.set)
        
        log_tree.pack(side='left', fill='both', expand=True, pady=10, padx=10)
        scrollbar.pack(side='right', fill='y', padx=10, pady=10)
        
        def refresh_logs():
            log_tree.delete(*log_tree.get_children())
            logs = self.db.get_logs()
            for log in logs:
                log_tree.insert('', 0, text=log[0], values=(log[1], log[2], log[3]))
        
        ttk.Button(view_frame, text="Refresh", command=refresh_logs).pack(pady=10)
        refresh_logs()
        
        # Reports Tab for Admin
        report_frame = ttk.Frame(notebook)
        notebook.add(report_frame, text="Generate & View Reports")
        
        # Left side - Logs list
        left_frame = ttk.Frame(report_frame)
        left_frame.pack(side='left', fill='both', expand=True, padx=10, pady=10)
        
        ttk.Label(left_frame, text="Available Logs:", font=("Arial", 10, "bold")).pack(pady=5)
        
        admin_log_tree = ttk.Treeview(left_frame, columns=("Name", "By"), height=15)
        admin_log_tree.heading('#0', text='ID')
        admin_log_tree.heading('Name', text='Log Name')
        admin_log_tree.heading('By', text='By')
        
        scrollbar_logs = ttk.Scrollbar(left_frame, orient='vertical', command=admin_log_tree.yview)
        admin_log_tree.configure(yscroll=scrollbar_logs.set)
        
        admin_log_tree.pack(side='left', fill='both', expand=True)
        scrollbar_logs.pack(side='right', fill='y')
        
        def refresh_admin_logs():
            admin_log_tree.delete(*admin_log_tree.get_children())
            logs = self.db.get_logs()
            for log in logs:
                admin_log_tree.insert('', 0, text=log[0], values=(log[1], log[2]))
        
        # Right side - Report display
        right_frame = ttk.Frame(report_frame)
        right_frame.pack(side='right', fill='both', expand=True, padx=10, pady=10)
        
        ttk.Label(right_frame, text="Report Details:", font=("Arial", 10, "bold")).pack(pady=5)
        
        admin_report_text = scrolledtext.ScrolledText(right_frame, height=25, width=60)
        admin_report_text.pack(fill='both', expand=True)
        
        self.admin_report_display = admin_report_text
        
        def generate_admin_report():
            selected = admin_log_tree.selection()
            if not selected:
                messagebox.showwarning("Selection Error", "Please select a log")
                return
            
            log_id = int(admin_log_tree.item(selected[0])['text'])
            log_content = self.db.get_log_content(log_id)
            
            error_count, warning_count, top_errors, rca = LogAnalyzer.analyze(log_content)
            
            if self.db.save_report(log_id, error_count, warning_count, top_errors, rca):
                self.show_admin_report(log_id, error_count, warning_count, top_errors, rca)
                messagebox.showinfo("Success", "Report generated successfully")
            else:
                messagebox.showerror("Error", "Failed to generate report")
        
        button_frame_admin = ttk.Frame(left_frame)
        button_frame_admin.pack(pady=10)
        ttk.Button(button_frame_admin, text="Refresh Logs", command=refresh_admin_logs).pack(side='left', padx=5)
        ttk.Button(button_frame_admin, text="Generate Report", command=generate_admin_report).pack(side='left', padx=5)
        
        refresh_admin_logs()
        
        # User Management Tab
        user_frame = ttk.Frame(notebook)
        notebook.add(user_frame, text="User Management")
        
        # User list
        list_frame = ttk.LabelFrame(user_frame, text="Registered Users", padding="10")
        list_frame.pack(fill='both', expand=True, padx=10, pady=10)
        
        user_tree = ttk.Treeview(list_frame, columns=("Username", "Role"), height=15)
        user_tree.heading('#0', text='ID')
        user_tree.heading('Username', text='Username')
        user_tree.heading('Role', text='Role')
        
        scrollbar_users = ttk.Scrollbar(list_frame, orient='vertical', command=user_tree.yview)
        user_tree.configure(yscroll=scrollbar_users.set)
        
        user_tree.pack(side='left', fill='both', expand=True)
        scrollbar_users.pack(side='right', fill='y')
        
        def refresh_users():
            user_tree.delete(*user_tree.get_children())
            users = self.db.get_all_users()
            for user in users:
                user_tree.insert('', 0, text=user[0], values=(user[1], user[2]))
        
        # Create user section
        create_frame = ttk.LabelFrame(user_frame, text="Create New User", padding="10")
        create_frame.pack(fill='x', padx=10, pady=10)
        
        ttk.Label(create_frame, text="Username:").grid(row=0, column=0, sticky='w', padx=5, pady=5)
        new_user_entry = ttk.Entry(create_frame, width=25)
        new_user_entry.grid(row=0, column=1, padx=5, pady=5)
        
        ttk.Label(create_frame, text="Password:").grid(row=1, column=0, sticky='w', padx=5, pady=5)
        new_pass_entry = ttk.Entry(create_frame, width=25, show="•")
        new_pass_entry.grid(row=1, column=1, padx=5, pady=5)
        
        ttk.Label(create_frame, text="Role:").grid(row=2, column=0, sticky='w', padx=5, pady=5)
        role_var = tk.StringVar(value="user")
        role_combo = ttk.Combobox(create_frame, textvariable=role_var, values=["admin", "user"], state='readonly', width=22)
        role_combo.grid(row=2, column=1, padx=5, pady=5)
        
        def create_new_user():
            username = new_user_entry.get().strip()
            password = new_pass_entry.get()
            role = role_var.get()
            
            if not username or not password:
                messagebox.showwarning("Input Error", "Username and password required")
                return
            
            if len(password) < 6:
                messagebox.showwarning("Password Error", "Password must be at least 6 characters")
                return
            
            if self.db.create_user(username, password, role):
                messagebox.showinfo("Success", f"User '{username}' created successfully!")
                new_user_entry.delete(0, tk.END)
                new_pass_entry.delete(0, tk.END)
                refresh_users()
        
        def delete_selected_user():
            selected = user_tree.selection()
            if not selected:
                messagebox.showwarning("Selection Error", "Please select a user to delete")
                return
            
            user_id = int(user_tree.item(selected[0])['text'])
            username = user_tree.item(selected[0])['values'][0]
            
            if user_id == 1:  # Prevent deleting first admin
                messagebox.showwarning("Cannot Delete", "Cannot delete the default admin user")
                return
            
            if messagebox.askyesno("Confirm Delete", f"Delete user '{username}'?"):
                if self.db.delete_user(user_id):
                    messagebox.showinfo("Success", f"User '{username}' deleted")
                    refresh_users()
        
        button_frame_users = ttk.Frame(create_frame)
        button_frame_users.grid(row=3, column=0, columnspan=2, pady=15)
        ttk.Button(button_frame_users, text="Create User", command=create_new_user).pack(side='left', padx=5)
        ttk.Button(button_frame_users, text="Refresh List", command=refresh_users).pack(side='left', padx=5)
        ttk.Button(button_frame_users, text="Delete Selected User", command=delete_selected_user).pack(side='left', padx=5)
        
        refresh_users()
    
    # ============== USER PAGE ==============
    def show_user_page(self):
        self.clear_window()
        
        # Header
        header = ttk.Frame(self.root)
        header.pack(fill='x', padx=10, pady=10)
        ttk.Label(header, text=f"User Panel - {self.current_user}", font=("Arial", 14, "bold")).pack(side='left')
        ttk.Button(header, text="Logout", command=self.show_login_page).pack(side='right')
        
        # Notebook tabs
        notebook = ttk.Notebook(self.root)
        notebook.pack(fill='both', expand=True, padx=10, pady=10)
        
        # Available Logs Tab
        logs_frame = ttk.Frame(notebook)
        notebook.add(logs_frame, text="Available Logs")
        
        log_tree = ttk.Treeview(logs_frame, columns=("Name", "By", "Date"), height=10)
        log_tree.heading('#0', text='ID')
        log_tree.heading('Name', text='Log Name')
        log_tree.heading('By', text='Uploaded By')
        log_tree.heading('Date', text='Date')
        
        scrollbar = ttk.Scrollbar(logs_frame, orient='vertical', command=log_tree.yview)
        log_tree.configure(yscroll=scrollbar.set)
        
        log_tree.pack(side='left', fill='both', expand=True, pady=10, padx=10)
        scrollbar.pack(side='right', fill='y', padx=10, pady=10)
        
        def refresh_logs():
            log_tree.delete(*log_tree.get_children())
            logs = self.db.get_logs()
            for log in logs:
                log_tree.insert('', 0, text=log[0], values=(log[1], log[2], log[3]))
        
        button_frame = ttk.Frame(logs_frame)
        button_frame.pack(pady=10)
        
        def generate_report():
            selected = log_tree.selection()
            if not selected:
                messagebox.showwarning("Selection Error", "Please select a log")
                return
            
            log_id = int(log_tree.item(selected[0])['text'])
            log_content = self.db.get_log_content(log_id)
            
            error_count, warning_count, top_errors, rca = LogAnalyzer.analyze(log_content)
            
            if self.db.save_report(log_id, error_count, warning_count, top_errors, rca):
                self.show_report(log_id, error_count, warning_count, top_errors, rca)
        
        ttk.Button(button_frame, text="Refresh", command=refresh_logs).pack(side='left', padx=5)
        ttk.Button(button_frame, text="Generate Report", command=generate_report).pack(side='left', padx=5)
        refresh_logs()
        
        # Reports Tab
        report_frame = ttk.Frame(notebook)
        notebook.add(report_frame, text="Reports")
        
        report_text = scrolledtext.ScrolledText(report_frame, height=30, width=100)
        report_text.pack(fill='both', expand=True, padx=10, pady=10)
        
        self.report_display = report_text
    
    def show_report(self, log_id, error_count, warning_count, top_errors, rca):
        report_text = f"""
{'='*80}
                    LOG ANALYSIS REPORT
{'='*80}

Log ID: {log_id}
Analysis Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

SUMMARY
{'-'*80}
Total Errors: {error_count}
Total Warnings: {warning_count}
Status: {'✓ HEALTHY' if error_count == 0 else '✗ ISSUES FOUND'}

TOP ERRORS
{'-'*80}
{top_errors if top_errors else 'No errors found'}

{rca}

{'='*80}
"""
        self.report_display.delete(1.0, tk.END)
        self.report_display.insert(1.0, report_text)
    
    def show_admin_report(self, log_id, error_count, warning_count, top_errors, rca):
        report_text = f"""
{'='*60}
                    LOG ANALYSIS REPORT
{'='*60}

Log ID: {log_id}
Analysis Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

SUMMARY
{'-'*60}
Total Errors: {error_count}
Total Warnings: {warning_count}
Status: {'HEALTHY' if error_count == 0 else 'ISSUES FOUND'}

TOP ERRORS
{'-'*60}
{top_errors if top_errors else 'No errors found'}

{rca}

{'='*60}
"""
        self.admin_report_display.delete(1.0, tk.END)
        self.admin_report_display.insert(1.0, report_text)
if __name__ == "__main__":
    root = tk.Tk()
    app = LogAnalyzerApp(root)
    root.mainloop()