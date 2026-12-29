from flask import Flask, jsonify, render_template, request
from flask_login import LoginManager
from flask_socketio import SocketIO
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFError, CSRFProtect
from sqlalchemy import event
from sqlalchemy.engine import Engine
from sqlite3 import Connection as SQLite3Connection

db = SQLAlchemy()
login_manager = LoginManager()
socketio = SocketIO(cors_allowed_origins='*')
csrf = CSRFProtect()

login_manager.login_view = 'auth.login'
login_manager.login_message = 'Please sign in to access the Check Post System.'
login_manager.login_message_category = 'warning'


@event.listens_for(Engine, 'connect')
def _enable_sqlite_foreign_keys(dbapi_connection, _connection_record):
    if isinstance(dbapi_connection, SQLite3Connection):
        cursor = dbapi_connection.cursor()
        cursor.execute('PRAGMA foreign_keys=ON')
        cursor.close()


def create_app(config_object=None):
    app = Flask(__name__)
    if config_object is None:
        from config import Config
        config_object = Config
    app.config.from_object(config_object)

    # Ensure required local directories exist
    app.config['VAULT_DIR'].mkdir(parents=True, exist_ok=True)
    (app.instance_path and __import__('pathlib').Path(app.instance_path).mkdir(parents=True, exist_ok=True))

    db.init_app(app)
    login_manager.init_app(app)
    socketio.init_app(app)
    csrf.init_app(app)

    from smg.models import User

    @login_manager.user_loader
    def load_user(user_id: str):
        return db.session.get(User, user_id)

    # Register blueprints
    from smg.routes.auth import auth_bp
    from smg.routes.main import main_bp
    from smg.routes.admin import admin_bp
    from smg.routes.posts import posts_bp
    from smg.routes.inspections import inspections_bp
    from smg.routes.evidence import evidence_bp
    from smg.routes.incidents import handle_socket_connect, incidents_bp
    from smg.routes.reports import reports_bp

    socketio.on_event('connect', handle_socket_connect)

    app.register_blueprint(auth_bp)
    app.register_blueprint(main_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(posts_bp)
    app.register_blueprint(inspections_bp)
    app.register_blueprint(evidence_bp)
    app.register_blueprint(incidents_bp)
    app.register_blueprint(reports_bp)

    from smg.helpers import format_ist

    app.jinja_env.filters['ist'] = lambda dt: format_ist(dt, '%Y-%m-%d %H:%M IST')
    app.jinja_env.filters['ist_sec'] = lambda dt: format_ist(dt, '%Y-%m-%d %H:%M:%S IST')
    app.jinja_env.filters['ist_date'] = lambda dt: format_ist(dt, '%Y-%m-%d')

    @app.context_processor
    def inject_unread_alerts():
        from flask_login import current_user
        from smg.models import Notification
        count = 0
        if current_user.is_authenticated:
            q = Notification.query.filter_by(is_read=False)
            if current_user.role == 'OFFICER':
                q = q.filter(
                    db.or_(
                        Notification.recipient_id == current_user.id,
                        Notification.post_id == current_user.assigned_post_id,
                    )
                )
            count = q.count()
        return {'unread_alerts_count': count}

    def _wants_json() -> bool:
        return (
            request.path.startswith('/scope-check/')
            or request.path.startswith('/api/')
            or request.headers.get('X-Requested-With') == 'XMLHttpRequest'
            or (
                request.accept_mimetypes.best == 'application/json'
                and request.accept_mimetypes['application/json']
                > request.accept_mimetypes['text/html']
            )
        )

    # Error handlers
    @app.errorhandler(401)
    def unauthorized(_err):
        if _wants_json():
            return jsonify({'allowed': False, 'message': 'Authentication required.'}), 401
        return render_template('errors/403.html'), 401

    @app.errorhandler(403)
    def forbidden(_err):
        if _wants_json():
            return jsonify({
                'allowed': False,
                'message': 'Access denied. Your role does not have permission for this route.',
            }), 403
        return render_template('errors/403.html'), 403

    @app.errorhandler(CSRFError)
    def handle_csrf_error(err):
        from flask import flash, redirect, url_for
        if _wants_json():
            return jsonify({'allowed': False, 'message': f'Security token expired or missing: {err.description}'}), 400
        flash('Form session expired (security token invalid). Please refresh and submit again.', 'warning')
        return redirect(request.referrer or url_for('main.dashboard'))

    @app.errorhandler(404)
    def not_found(_err):
        if _wants_json():
            return jsonify({'error': 'Resource not found.'}), 404
        return render_template('errors/404.html'), 404

    # CLI command: flask init-db
    @app.cli.command('init-db')
    def init_db_command():
        from smg.seed import init_and_seed
        init_and_seed()
        print('Database initialized and seeded with simulated Shivamogga data.')

    # Automatically create tables on startup (idempotent)
    with app.app_context():
        db.create_all()

    return app
