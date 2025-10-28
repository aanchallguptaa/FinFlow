# app.py
from flask import Flask, request, jsonify, redirect, url_for, render_template, flash
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime, timedelta
from werkzeug.security import generate_password_hash, check_password_hash
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from sqlalchemy import func, extract # Import func and extract for aggregation
import os

app = Flask(__name__)

# --- Configuration ---
# Generate a strong secret key for session management
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY') or 'you-will-never-guess-this-super-secret-key-for-dev'
# For production, always set this via an environment variable!

# Configure SQLite database
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, 'finance_tracker.db')
app.config['SQLALCHEMY_DATABASE_URI'] = f'sqlite:///{DB_PATH}'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False # Suppress warning

db = SQLAlchemy(app)
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login' # The endpoint name for the login page

# --- Database Models ---

class User(db.Model, UserMixin):
    """Represents an application user."""
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(128))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    # Relationships
    transactions = db.relationship('Transaction', backref='user', lazy=True, cascade="all, delete-orphan")
    categories = db.relationship('Category', backref='user', lazy=True, cascade="all, delete-orphan")
    budgets = db.relationship('Budget', backref='user', lazy=True, cascade="all, delete-orphan")
    rules = db.relationship('CategorizationRule', backref='user', lazy=True, cascade="all, delete-orphan")

    def set_password(self, password):
        """Hashes the password and stores it."""
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        """Checks if the provided password matches the stored hash."""
        return check_password_hash(self.password_hash, password)

    def __repr__(self):
        return f'<User {self.username}>'

class Category(db.Model):
    """Defines spending/income categories for a user."""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    name = db.Column(db.String(100), nullable=False)
    type = db.Column(db.String(20), nullable=False, default='expense') # 'expense' or 'income'
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    # Ensure category names are unique per user
    __table_args__ = (db.UniqueConstraint('user_id', 'name', name='_user_category_uc'),)

    def __repr__(self):
        return f'<Category {self.name} (User:{self.user_id})>'

class Transaction(db.Model):
    """Represents an individual financial transaction."""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    category_id = db.Column(db.Integer, db.ForeignKey('category.id'), nullable=True) # Nullable for uncategorized transactions
    amount = db.Column(db.Float, nullable=False)
    type = db.Column(db.String(20), nullable=False) # 'income' or 'expense'
    description = db.Column(db.String(255), nullable=True)
    transaction_date = db.Column(db.DateTime, nullable=False, default=datetime.utcnow) # Date of the transaction
    created_at = db.Column(db.DateTime, default=datetime.utcnow) # When the record was created

    def __repr__(self):
        return f'<Transaction {self.amount} ({self.type}) on {self.transaction_date.strftime("%Y-%m-%d")}>'

class Budget(db.Model):
    """Sets a budget for a specific category for a given month/year."""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    category_id = db.Column(db.Integer, db.ForeignKey('category.id'), nullable=False)
    amount = db.Column(db.Float, nullable=False)
    month = db.Column(db.Integer, nullable=False) # 1-12
    year = db.Column(db.Integer, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    # Ensure only one budget per category per month/year per user
    __table_args__ = (db.UniqueConstraint('user_id', 'category_id', 'month', 'year', name='_user_category_month_year_uc'),)

    def __repr__(self):
        return f'<Budget {self.amount} for Category:{self.category_id} in {self.month}/{self.year}>'

class CategorizationRule(db.Model):
    """Defines rules to automatically categorize transactions based on keywords."""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    category_id = db.Column(db.Integer, db.ForeignKey('category.id'), nullable=False)
    keyword = db.Column(db.String(255), nullable=False) # The keyword/phrase to match
    match_type = db.Column(db.String(50), nullable=False, default='contains') # 'contains', 'starts_with', 'exact'
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    # Ensure keywords are unique per user (to avoid conflicting rules)
    __table_args__ = (db.UniqueConstraint('user_id', 'keyword', name='_user_rule_keyword_uc'),)

    def __repr__(self):
        return f'<Rule "{self.keyword}" -> Category:{self.category_id} (User:{self.user_id})>'

# --- Flask-Login User Loader ---
@login_manager.user_loader
def load_user(user_id):
    """Required by Flask-Login to reload the user object from the user ID stored in the session."""
    return User.query.get(int(user_id))

# --- Routes ---

@app.route('/')
def index():
    """Renders the main application page."""
    return render_template('index.html')

@app.route('/api/register', methods=['POST'])
def register():
    """API endpoint for user registration."""
    data = request.get_json()
    username = data.get('username')
    email = data.get('email')
    password = data.get('password')

    if not all([username, email, password]):
        return jsonify({'message': 'Missing username, email, or password'}), 400

    if User.query.filter_by(username=username).first():
        return jsonify({'message': 'Username already exists'}), 409
    if User.query.filter_by(email=email).first():
        return jsonify({'message': 'Email already registered'}), 409

    new_user = User(username=username, email=email)
    new_user.set_password(password)
    db.session.add(new_user)
    db.session.commit()

    login_user(new_user)
    return jsonify({'message': 'Registration successful!', 'username': new_user.username, 'email': new_user.email}), 201

@app.route('/api/login', methods=['POST'])
def login():
    """API endpoint for user login."""
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')

    if not all([username, password]):
        return jsonify({'message': 'Missing username or password'}), 400

    user = User.query.filter_by(username=username).first()

    if user is None or not user.check_password(password):
        return jsonify({'message': 'Invalid username or password'}), 401

    login_user(user)
    return jsonify({'message': 'Login successful!', 'username': user.username, 'email': user.email})

@app.route('/api/logout', methods=['POST'])
@login_required
def logout():
    """API endpoint for user logout."""
    logout_user()
    return jsonify({'message': 'Logged out successfully!'})

@app.route('/api/user', methods=['GET'])
@login_required
def get_user_info():
    """API endpoint to get current logged-in user's information."""
    return jsonify({
        'id': current_user.id,
        'username': current_user.username,
        'email': current_user.email
    })

# --- Category API Endpoints ---
@app.route('/api/categories', methods=['GET'])
@login_required
def get_categories():
    """Returns all categories for the current user."""
    categories = Category.query.filter_by(user_id=current_user.id).order_by(Category.name).all()
    return jsonify([{
        'id': c.id,
        'name': c.name,
        'type': c.type
    } for c in categories])

@app.route('/api/categories', methods=['POST'])
@login_required
def create_category():
    """Creates a new category for the current user."""
    data = request.get_json()
    name = data.get('name')
    type = data.get('type', 'expense') # Default to 'expense'

    if not name:
        return jsonify({'message': 'Category name is required'}), 400

    # Check for unique name for this user
    if Category.query.filter_by(user_id=current_user.id, name=name).first():
        return jsonify({'message': 'Category with this name already exists'}), 409

    new_category = Category(user_id=current_user.id, name=name, type=type)
    db.session.add(new_category)
    db.session.commit()
    return jsonify({
        'message': 'Category created successfully!',
        'category': {'id': new_category.id, 'name': new_category.name, 'type': new_category.type}
    }), 201

# --- Transaction API Endpoints ---
def apply_categorization_rules(transaction_description, user_id):
    """Applies categorization rules to a transaction description."""
    rules = CategorizationRule.query.filter_by(user_id=user_id).all()
    for rule in rules:
        keyword = rule.keyword.lower()
        description = transaction_description.lower() if transaction_description else ""

        if rule.match_type == 'contains' and keyword in description:
            return rule.category_id
        elif rule.match_type == 'starts_with' and description.startswith(keyword):
            return rule.category_id
        elif rule.match_type == 'exact' and description == keyword:
            return rule.category_id
    return None # No matching rule found

@app.route('/api/transactions', methods=['GET'])
@login_required
def get_transactions():
    """Returns all transactions for the current user, with optional filters."""
    # Get query parameters for filtering
    start_date_str = request.args.get('start_date')
    end_date_str = request.args.get('end_date')
    category_id = request.args.get('category_id')
    transaction_type = request.args.get('type') # 'income' or 'expense'

    transactions_query = Transaction.query.filter_by(user_id=current_user.id)

    if start_date_str:
        try:
            start_date = datetime.strptime(start_date_str, '%Y-%m-%d')
            transactions_query = transactions_query.filter(Transaction.transaction_date >= start_date)
        except ValueError:
            return jsonify({'message': 'Invalid start_date format. Use YYYY-MM-DD.'}), 400
    if end_date_str:
        try:
            end_date = datetime.strptime(end_date_str, '%Y-%m-%d') + timedelta(days=1) # Include whole end day
            transactions_query = transactions_query.filter(Transaction.transaction_date < end_date)
        except ValueError:
            return jsonify({'message': 'Invalid end_date format. Use YYYY-MM-DD.'}), 400
    if category_id:
        transactions_query = transactions_query.filter_by(category_id=category_id)
    if transaction_type:
        transactions_query = transactions_query.filter_by(type=transaction_type)

    transactions = transactions_query.order_by(Transaction.transaction_date.desc(), Transaction.created_at.desc()).all()

    transactions_data = []
    for t in transactions:
        category_name = None
        if t.category_id:
            category = Category.query.get(t.category_id)
            if category:
                category_name = category.name

        transactions_data.append({
            'id': t.id,
            'amount': t.amount,
            'type': t.type,
            'description': t.description,
            'transaction_date': t.transaction_date.strftime('%Y-%m-%d'),
            'category_id': t.category_id,
            'category_name': category_name,
            'created_at': t.created_at.isoformat()
        })
    return jsonify(transactions_data)

@app.route('/api/transactions', methods=['POST'])
@login_required
def add_transaction():
    """Adds a new transaction for the current user."""
    data = request.get_json()
    amount = data.get('amount')
    transaction_type = data.get('type')
    description = data.get('description')
    transaction_date_str = data.get('transaction_date')
    category_id = data.get('category_id') # Can be provided directly or determined by rule

    if not all([amount, transaction_type, transaction_date_str]):
        return jsonify({'message': 'Missing amount, type, or transaction date'}), 400

    try:
        amount = float(amount)
        if amount <= 0:
            return jsonify({'message': 'Amount must be positive'}), 400
    except ValueError:
        return jsonify({'message': 'Invalid amount format'}), 400

    if transaction_type not in ['income', 'expense']:
        return jsonify({'message': 'Type must be "income" or "expense"'}), 400

    try:
        transaction_date = datetime.strptime(transaction_date_str, '%Y-%m-%d')
    except ValueError:
        return jsonify({'message': 'Invalid transaction_date format. Use YYYY-MM-DD.'}), 400

    # Apply categorization rules if no category_id is explicitly provided or if it's null
    if category_id is None or category_id == '': # Handle empty string from select as None
        auto_category_id = apply_categorization_rules(description, current_user.id)
        if auto_category_id:
            category_id = auto_category_id
    elif category_id: # If category_id is provided, validate it belongs to the user
        category = Category.query.filter_by(id=category_id, user_id=current_user.id).first()
        if not category:
            return jsonify({'message': 'Invalid category ID provided'}), 400

    new_transaction = Transaction(
        user_id=current_user.id,
        amount=amount,
        type=transaction_type,
        description=description,
        transaction_date=transaction_date,
        category_id=category_id
    )
    db.session.add(new_transaction)
    db.session.commit()

    category_name = None
    if new_transaction.category_id:
        category = Category.query.get(new_transaction.category_id)
        if category:
            category_name = category.name

    return jsonify({
        'message': 'Transaction added successfully!',
        'transaction': {
            'id': new_transaction.id,
            'amount': new_transaction.amount,
            'type': new_transaction.type,
            'description': new_transaction.description,
            'transaction_date': new_transaction.transaction_date.strftime('%Y-%m-%d'),
            'category_id': new_transaction.category_id,
            'category_name': category_name
        }
    }), 201

@app.route('/api/transactions/<int:transaction_id>', methods=['PUT'])
@login_required
def update_transaction(transaction_id):
    """Updates an existing transaction for the current user."""
    transaction = Transaction.query.filter_by(id=transaction_id, user_id=current_user.id).first()
    if not transaction:
        return jsonify({'message': 'Transaction not found or not authorized'}), 404

    data = request.get_json()
    
    # Update fields if provided
    if 'amount' in data:
        try:
            amount = float(data['amount'])
            if amount <= 0:
                return jsonify({'message': 'Amount must be positive'}), 400
            transaction.amount = amount
        except ValueError:
            return jsonify({'message': 'Invalid amount format'}), 400

    if 'type' in data:
        transaction_type = data['type']
        if transaction_type not in ['income', 'expense']:
            return jsonify({'message': 'Type must be "income" or "expense"'}), 400
        transaction.type = transaction_type

    if 'description' in data:
        transaction.description = data['description']

    if 'transaction_date' in data:
        try:
            transaction.transaction_date = datetime.strptime(data['transaction_date'], '%Y-%m-%d')
        except ValueError:
            return jsonify({'message': 'Invalid transaction_date format. Use YYYY-MM-DD.'}), 400

    # Handle category_id update: can be set to null or a valid category
    if 'category_id' in data:
        category_id = data['category_id']
        if category_id is not None and category_id != '': # If a category ID is provided
            category = Category.query.filter_by(id=category_id, user_id=current_user.id).first()
            if not category:
                return jsonify({'message': 'Invalid category ID provided'}), 400
            transaction.category_id = category_id
        else: # If category_id is null or empty string, set to None
            transaction.category_id = None
    else: # If category_id is not provided in update, re-apply rules based on description
        auto_category_id = apply_categorization_rules(transaction.description, current_user.id)
        if auto_category_id:
            transaction.category_id = auto_category_id

    db.session.commit()

    category_name = None
    if transaction.category_id:
        category = Category.query.get(transaction.category_id)
        if category:
            category_name = category.name

    return jsonify({
        'message': 'Transaction updated successfully!',
        'transaction': {
            'id': transaction.id,
            'amount': transaction.amount,
            'type': transaction.type,
            'description': transaction.description,
            'transaction_date': transaction.transaction_date.strftime('%Y-%m-%d'),
            'category_id': transaction.category_id,
            'category_name': category_name
        }
    })

@app.route('/api/transactions/<int:transaction_id>', methods=['DELETE'])
@login_required
def delete_transaction(transaction_id):
    """Deletes a transaction for the current user."""
    transaction = Transaction.query.filter_by(id=transaction_id, user_id=current_user.id).first()
    if not transaction:
        return jsonify({'message': 'Transaction not found or not authorized'}), 404

    db.session.delete(transaction)
    db.session.commit()
    return jsonify({'message': 'Transaction deleted successfully!'})

# --- Categorization Rules API Endpoints ---
@app.route('/api/rules', methods=['GET'])
@login_required
def get_rules():
    """Returns all categorization rules for the current user."""
    rules = CategorizationRule.query.filter_by(user_id=current_user.id).order_by(CategorizationRule.keyword).all()
    rules_data = []
    for rule in rules:
        category_name = Category.query.get(rule.category_id).name if Category.query.get(rule.category_id) else 'Unknown'
        rules_data.append({
            'id': rule.id,
            'keyword': rule.keyword,
            'match_type': rule.match_type,
            'category_id': rule.category_id,
            'category_name': category_name
        })
    return jsonify(rules_data)

@app.route('/api/rules', methods=['POST'])
@login_required
def create_rule():
    """Creates a new categorization rule for the current user."""
    data = request.get_json()
    keyword = data.get('keyword')
    category_id = data.get('category_id')
    match_type = data.get('match_type', 'contains') # Default to 'contains'

    if not all([keyword, category_id]):
        return jsonify({'message': 'Keyword and category are required'}), 400

    # Validate category exists and belongs to user
    category = Category.query.filter_by(id=category_id, user_id=current_user.id).first()
    if not category:
        return jsonify({'message': 'Invalid category ID provided'}), 400

    # Check for unique keyword for this user
    if CategorizationRule.query.filter_by(user_id=current_user.id, keyword=keyword).first():
        return jsonify({'message': 'A rule with this keyword already exists'}), 409

    new_rule = CategorizationRule(
        user_id=current_user.id,
        category_id=category_id,
        keyword=keyword,
        match_type=match_type
    )
    db.session.add(new_rule)
    db.session.commit()

    return jsonify({
        'message': 'Categorization rule created successfully!',
        'rule': {
            'id': new_rule.id,
            'keyword': new_rule.keyword,
            'match_type': new_rule.match_type,
            'category_id': new_rule.category_id,
            'category_name': category.name
        }
    }), 201

@app.route('/api/rules/<int:rule_id>', methods=['DELETE'])
@login_required
def delete_rule(rule_id):
    """Deletes a categorization rule for the current user."""
    rule = CategorizationRule.query.filter_by(id=rule_id, user_id=current_user.id).first()
    if not rule:
        return jsonify({'message': 'Rule not found or not authorized'}), 404

    db.session.delete(rule)
    db.session.commit()
    return jsonify({'message': 'Rule deleted successfully!'})

# --- Reporting API Endpoints ---
@app.route('/api/reports/summary', methods=['GET'])
@login_required
def get_summary_report():
    """
    Returns a summary of total income, expenses, and net for a given period.
    Query parameters: start_date (YYYY-MM-DD), end_date (YYYY-MM-DD)
    """
    start_date_str = request.args.get('start_date')
    end_date_str = request.args.get('end_date')

    transactions_query = Transaction.query.filter_by(user_id=current_user.id)

    if start_date_str:
        try:
            start_date = datetime.strptime(start_date_str, '%Y-%m-%d')
            transactions_query = transactions_query.filter(Transaction.transaction_date >= start_date)
        except ValueError:
            return jsonify({'message': 'Invalid start_date format. Use YYYY-MM-DD.'}), 400
    if end_date_str:
        try:
            end_date = datetime.strptime(end_date_str, '%Y-%m-%d') + timedelta(days=1)
            transactions_query = transactions_query.filter(Transaction.transaction_date < end_date)
        except ValueError:
            return jsonify({'message': 'Invalid end_date format. Use YYYY-MM-DD.'}), 400

    total_income = db.session.query(func.sum(Transaction.amount)).filter(
        Transaction.user_id == current_user.id,
        Transaction.type == 'income'
    ).filter(
        transactions_query.whereclause # Apply date filters from the main query
    ).scalar() or 0.0

    total_expenses = db.session.query(func.sum(Transaction.amount)).filter(
        Transaction.user_id == current_user.id,
        Transaction.type == 'expense'
    ).filter(
        transactions_query.whereclause # Apply date filters from the main query
    ).scalar() or 0.0

    net_savings = total_income - total_expenses

    return jsonify({
        'total_income': round(total_income, 2),
        'total_expenses': round(total_expenses, 2),
        'net_savings': round(net_savings, 2)
    })

@app.route('/api/reports/spending_by_category', methods=['GET'])
@login_required
def get_spending_by_category_report():
    """
    Returns spending breakdown by category for a given period.
    Query parameters: start_date (YYYY-MM-DD), end_date (YYYY-MM-DD)
    """
    start_date_str = request.args.get('start_date')
    end_date_str = request.args.get('end_date')

    query = db.session.query(
        Category.name,
        func.sum(Transaction.amount)
    ).join(Transaction, Category.id == Transaction.category_id).filter(
        Transaction.user_id == current_user.id,
        Transaction.type == 'expense'
    )

    if start_date_str:
        try:
            start_date = datetime.strptime(start_date_str, '%Y-%m-%d')
            query = query.filter(Transaction.transaction_date >= start_date)
        except ValueError:
            return jsonify({'message': 'Invalid start_date format. Use YYYY-MM-DD.'}), 400
    if end_date_str:
        try:
            end_date = datetime.strptime(end_date_str, '%Y-%m-%d') + timedelta(days=1)
            query = query.filter(Transaction.transaction_date < end_date)
        except ValueError:
            return jsonify({'message': 'Invalid end_date format. Use YYYY-MM-DD.'}), 400

    # Include uncategorized expenses
    uncategorized_expenses_query = db.session.query(
        func.sum(Transaction.amount)
    ).filter(
        Transaction.user_id == current_user.id,
        Transaction.type == 'expense',
        Transaction.category_id == None # Filter for uncategorized
    )
    if start_date_str:
        uncategorized_expenses_query = uncategorized_expenses_query.filter(Transaction.transaction_date >= start_date)
    if end_date_str:
        uncategorized_expenses_query = uncategorized_expenses_query.filter(Transaction.transaction_date < end_date)
    
    uncategorized_total = uncategorized_expenses_query.scalar() or 0.0

    results = query.group_by(Category.name).all()

    spending_data = [{'category': name, 'amount': round(amount, 2)} for name, amount in results]
    
    if uncategorized_total > 0:
        spending_data.append({'category': 'Uncategorized', 'amount': round(uncategorized_total, 2)})

    return jsonify(spending_data)

@app.route('/api/reports/monthly_trends', methods=['GET'])
@login_required
def get_monthly_trends_report():
    """
    Returns monthly income and expense totals for a given year.
    Query parameter: year (YYYY)
    """
    year_str = request.args.get('year')
    if not year_str:
        return jsonify({'message': 'Year parameter is required (YYYY).'}), 400

    try:
        year = int(year_str)
    except ValueError:
        return jsonify({'message': 'Invalid year format. Use YYYY.'}), 400

    # Query for monthly income
    monthly_income = db.session.query(
        extract('month', Transaction.transaction_date),
        func.sum(Transaction.amount)
    ).filter(
        Transaction.user_id == current_user.id,
        Transaction.type == 'income',
        extract('year', Transaction.transaction_date) == year
    ).group_by(
        extract('month', Transaction.transaction_date)
    ).all()

    # Query for monthly expenses
    monthly_expenses = db.session.query(
        extract('month', Transaction.transaction_date),
        func.sum(Transaction.amount)
    ).filter(
        Transaction.user_id == current_user.id,
        Transaction.type == 'expense',
        extract('year', Transaction.transaction_date) == year
    ).group_by(
        extract('month', Transaction.transaction_date)
    ).all()

    # Initialize data for all 12 months
    trends_data = {month: {'income': 0.0, 'expense': 0.0} for month in range(1, 13)}

    for month, amount in monthly_income:
        trends_data[month]['income'] = round(amount, 2)
    for month, amount in monthly_expenses:
        trends_data[month]['expense'] = round(amount, 2)

    # Convert to a list of objects, sorted by month
    result_list = []
    for month_num in range(1, 13):
        month_name = datetime(year, month_num, 1).strftime('%b') # e.g., Jan, Feb
        result_list.append({
            'month': month_name,
            'income': trends_data[month_num]['income'],
            'expense': trends_data[month_num]['expense']
        })

    return jsonify(result_list)


# --- Database Initialization ---
def create_tables():
    """Creates database tables if they don't exist."""
    with app.app_context():
        db.create_all()
        print(f"Database tables created or already exist at: {DB_PATH}")

if __name__ == '__main__':
    create_tables()
    app.run(debug=True)
