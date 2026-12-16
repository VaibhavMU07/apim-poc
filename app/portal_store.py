
import uuid
from app.store import PeopleStore

class PortalStore(PeopleStore):

    def _execute(self, query, params=(), fetch=False):
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(query, params)
                return cur.fetchall() if fetch else True

    def log_activity(self, user_id, activity_type, description):
        self._execute("""
            INSERT INTO adb_employee_poc.employee_security.peoplecore_activities
            (activity_id,user_id,activity_type,description,ip_address,created_at)
            VALUES (?,?,?,?,?,current_timestamp())
        """, (
            str(uuid.uuid4()), user_id, activity_type,
            description, "Not captured"
        ))

    def activities(self, user_id, limit=50):
        return self._execute("""
            SELECT activity_id,activity_type,description,created_at
            FROM adb_employee_poc.employee_security.peoplecore_activities
            WHERE user_id=?
            ORDER BY created_at DESC
            LIMIT ?
        """, (user_id, limit), True)

    def transactions(self, user_id, search=""):
        query = """
            SELECT transaction_id,reference_number,description,
                   transaction_type,amount,currency,status,transaction_date
            FROM adb_employee_poc.employee_security.peoplecore_transactions
            WHERE user_id=?
        """
        params = [user_id]

        if search:
            query += " AND (reference_number LIKE ? OR description LIKE ?)"
            params.extend([f"%{search}%", f"%{search}%"])

        query += " ORDER BY transaction_date DESC LIMIT 100"
        return self._execute(query, tuple(params), True)

    def create_demo_transaction(self, user_id, description, kind, amount):
        self._execute("""
            INSERT INTO adb_employee_poc.employee_security.peoplecore_transactions
            (transaction_id,user_id,reference_number,description,
             transaction_type,amount,currency,status,transaction_date)
            VALUES (?,?,?,?,?,?,?,'Completed',current_timestamp())
        """, (
            str(uuid.uuid4()), user_id,
            "PC-" + uuid.uuid4().hex[:10].upper(),
            description, kind, amount, "INR"
        ))

    def notifications(self, user_id):
        return self._execute("""
            SELECT notification_id,title,message,category,is_read,created_at
            FROM adb_employee_poc.employee_security.peoplecore_notifications
            WHERE user_id=?
            ORDER BY created_at DESC LIMIT 100
        """, (user_id,), True)

    def add_notification(self, user_id, title, message, category="Account"):
        self._execute("""
            INSERT INTO adb_employee_poc.employee_security.peoplecore_notifications
            (notification_id,user_id,title,message,category,is_read,created_at)
            VALUES (?,?,?,?,?,false,current_timestamp())
        """, (str(uuid.uuid4()), user_id, title, message, category))

    def mark_notification_read(self, user_id, notification_id):
        self._execute("""
            UPDATE adb_employee_poc.employee_security.peoplecore_notifications
            SET is_read=true
            WHERE user_id=? AND notification_id=?
        """, (user_id, notification_id))

    def create_ticket(self, user_id, subject, description):
        ticket_id = str(uuid.uuid4())
        self._execute("""
            INSERT INTO adb_employee_poc.employee_security.peoplecore_support_tickets
            (ticket_id,user_id,subject,description,status,priority,created_at)
            VALUES (?,?,?,?,'Open','Normal',current_timestamp())
        """, (ticket_id, user_id, subject, description))
        return ticket_id

    def tickets(self, user_id):
        return self._execute("""
            SELECT ticket_id,subject,description,status,priority,created_at,updated_at
            FROM adb_employee_poc.employee_security.peoplecore_support_tickets
            WHERE user_id=?
            ORDER BY created_at DESC LIMIT 100
        """, (user_id,), True)
