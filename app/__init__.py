from __future__ import annotations
import csv, io, json, os, re, secrets, mimetypes, hashlib
import html, zipfile, subprocess, tempfile, urllib.request
from datetime import datetime, timezone, timedelta
from decimal import Decimal, InvalidOperation
from pathlib import Path
from urllib.parse import urlsplit
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort, send_file, jsonify, current_app
from flask_wtf.csrf import CSRFProtect
from werkzeug.utils import secure_filename
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import generate_password_hash
from cryptography.fernet import Fernet
import cloudinary
import cloudinary.uploader
import cloudinary.utils
from .db import init_db, close_db, get_db, row, rows, now, audit
from .auth import current_user, login_user, logout_user, login, role_required, student_required, staff_required, admin_required, assigned_student, set_password, current_platform_admin, platform_login, platform_logout, platform_admin_required, set_platform_admin_password
from .auth import complete_platform_login
from .auth import (
    platform_auth_is_locked,
    record_platform_auth_failure,
    clear_platform_auth_failures,
    owner_invitation_is_locked,
    record_owner_invitation_failure,
    clear_owner_invitation_failures,
)
from .platform_mfa import (
    start_mfa_setup,
    activate_mfa,
    verify_platform_totp,
    verify_platform_recovery_code,
)


ALLOWED_UPLOADS={'pdf','png','jpg','jpeg','docx','pptx','ppt'}
def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)

    database_url = os.getenv('DATABASE_URL')

    if database_url and database_url.startswith('postgres://'):
        database_url = database_url.replace('postgres://', 'postgresql://', 1)

    app.config.from_mapping(
        APP_ENV=os.getenv('APP_ENV', 'development').strip().lower(),
        SECRET_KEY=os.getenv('FLASK_SECRET_KEY') or 'dev-only-change-me',
        MFA_ENCRYPTION_KEY=os.getenv('MFA_ENCRYPTION_KEY'),
        PUBLIC_BASE_URL=os.getenv('HSH_PUBLIC_BASE_URL', '').rstrip('/'),
        DATABASE_URL=database_url,
        DATABASE_PATH=os.getenv(
            'HUB_DATABASE_PATH',
            str(Path(app.instance_path) / 'hub.db')
        ),
        UPLOAD_DIR=os.getenv(
            'HUB_UPLOAD_DIR',
            str(Path(app.instance_path) / 'uploads')
        ),
        MAX_CONTENT_LENGTH=25 * 1024 * 1024,
        SEED_DEMO_DATA=os.getenv(
            'SEED_DEMO_DATA',
            'false'
        ).lower() == 'true',
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE='Lax',
        PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
        SESSION_REFRESH_EACH_REQUEST=False
    )

    if test_config:
        app.config.update(test_config)

    production_mode = app.config.get('APP_ENV') == 'production'
    if production_mode:
        app.wsgi_app = ProxyFix(
            app.wsgi_app,
            x_for=0,
            x_proto=1,
            x_host=0,
            x_port=0,
            x_prefix=0,
        )
    if production_mode:
        secret_key = app.config.get('SECRET_KEY')
        if (
            not isinstance(secret_key, str)
            or len(secret_key.encode('utf-8')) < 32
            or secret_key == 'dev-only-change-me'
        ):
            raise RuntimeError(
                'Production requires FLASK_SECRET_KEY with at least '
                '32 bytes of secret material.'
            )

        mfa_key = app.config.get('MFA_ENCRYPTION_KEY')
        try:
            if not isinstance(mfa_key, str):
                raise ValueError()
            Fernet(mfa_key.encode('utf-8'))
        except (TypeError, ValueError):
            raise RuntimeError(
                'Production requires a valid MFA_ENCRYPTION_KEY.'
            ) from None

    app.config['SESSION_COOKIE_SECURE'] = production_mode
    app.config['SESSION_COOKIE_HTTPONLY'] = True
    app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
    app.config['WTF_CSRF_SSL_STRICT'] = production_mode

    if production_mode:
        app.config['DEBUG'] = False
        app.config['PREFERRED_URL_SCHEME'] = 'https'

    csrf = CSRFProtect()
    csrf.init_app(app)

    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault(
            'X-Content-Type-Options', 'nosniff'
        )
        response.headers.setdefault(
            'X-Frame-Options', 'DENY'
        )
        if request.path.startswith('/setup-owner'):
            response.headers['Referrer-Policy'] = 'no-referrer'
        else:
            response.headers.setdefault(
                'Referrer-Policy',
                'strict-origin-when-cross-origin'
            )

        # Platform pages can contain authentication and recovery secrets.
        # Prevent browsers and intermediary caches from storing these responses.
        if (
            request.path.startswith('/platform/')
            or request.path.startswith('/setup-owner')
        ):
            response.headers['Cache-Control'] = 'no-store'
            response.headers['Pragma'] = 'no-cache'
            response.headers['Expires'] = '0'

        if production_mode:
            response.headers.setdefault(
                'Strict-Transport-Security',
                'max-age=31536000'
            )

        return response

    cloudinary.config(
        cloud_name=os.getenv("CLOUDINARY_CLOUD_NAME"),
        api_key=os.getenv("CLOUDINARY_API_KEY"),
        api_secret=os.getenv("CLOUDINARY_API_SECRET"),
        secure=True
    )

    Path(app.config['UPLOAD_DIR']).mkdir(parents=True, exist_ok=True)
    app.teardown_appcontext(close_db)

    with app.app_context():
        init_db()
    @app.context_processor
    def inject():
        user = current_user()

        if user:
            organisation_id = user['organisation_id']

            classes = rows(
                'SELECT * FROM classes WHERE organisation_id=? ORDER BY id',
                (organisation_id,)
            )

            subjects = rows(
                'SELECT * FROM subjects WHERE organisation_id=? ORDER BY name',
                (organisation_id,)
            )
        else:
            classes = []
            subjects = []

        return {
            'user': user,
            'classes': classes,
            'subjects': subjects,
            'current_path': request.path
        }

    @app.get('/')
    def home():
        return redirect(url_for('dashboard')) if current_user() else render_template('landing.html')

    @app.get('/health')
    def health():
        return jsonify({
            'ok': True,
            'service': 'holiday-coaching-hub',
            'database': 'postgresql' if app.config.get('DATABASE_URL') else 'sqlite'
          })
    @app.get('/manus-routes.json')
    def route_manifest(): return jsonify({'routes':[{'path':'/','title':'Holiday Coaching Hub'},{'path':'/login','title':'Sign in'},{'path':'/dashboard','title':'Dashboard'},{'path':'/library','title':'Library'},{'path':'/timetable','title':'Timetable'},{'path':'/tests','title':'Assessments'},{'path':'/videos','title':'Video lessons'}]})
    def pending_platform_admin():
        """Return a valid, short-lived password-authenticated admin."""
        import time

        admin_id = session.get("pending_platform_admin_id")
        started_at = session.get("pending_platform_login_at")
        current_time = int(time.time())

        if (
            not admin_id
            or not isinstance(started_at, int)
            or current_time < started_at
            or current_time - started_at > 300
        ):
            session.pop("pending_platform_admin_id", None)
            session.pop("pending_platform_login_at", None)
            session.pop("pending_platform_mfa_verified_at", None)
            return None

        admin = row(
            """
            SELECT id, full_name, email, is_active,
                   must_change_password, mfa_enabled
            FROM platform_admins
            WHERE id = ? AND is_active = 1
            """,
            (admin_id,)
        )

        if not admin:
            session.pop("pending_platform_admin_id", None)
            session.pop("pending_platform_login_at", None)
            session.pop("pending_platform_mfa_verified_at", None)
            return None

        return admin

    @app.route('/platform/login', methods=['GET', 'POST'])
    def platform_login_view():
        if request.method == 'POST':
            admin = platform_login(
                request.form.get('email', ''),
                request.form.get('password', '')
            )
            if admin:
                destination = (
                    'platform_mfa_verify_view'
                    if admin['mfa_enabled']
                    else 'platform_mfa_setup_view'
                )
                return redirect(url_for(destination))

            flash('Platform sign-in failed. Check your credentials.', 'error')

        return render_template('platform_login.html')

    @app.route('/platform/mfa/setup', methods=['GET', 'POST'])
    def platform_mfa_setup_view():
        admin = pending_platform_admin()
        if not admin:
            flash('Your pending sign-in expired. Please sign in again.', 'error')
            return redirect(url_for('platform_login_view'))

        if admin['mfa_enabled']:
            return redirect(url_for('platform_mfa_verify_view'))

        if request.method == 'POST':
            identity = str(admin['id'])

            if platform_auth_is_locked('mfa_enrollment', identity):
                flash(
                    'Too many invalid authenticator codes. Please try again later.',
                    'error'
                )
                return redirect(url_for('platform_mfa_setup_view'))

            recovery_codes = activate_mfa(
                admin['id'],
                request.form.get('code', '').strip()
            )

            if not recovery_codes:
                record_platform_auth_failure('mfa_enrollment', identity)
                flash(
                    'The authenticator code was invalid or expired. '
                    'Please scan the current QR code and try again.',
                    'error'
                )
                return redirect(url_for('platform_mfa_setup_view'))

            clear_platform_auth_failures('mfa_enrollment', identity)

            import time
            session['pending_platform_mfa_verified_at'] = int(time.time())

            completed_admin = complete_platform_login(admin['id'])
            if not completed_admin:
                flash('Sign-in could not be completed. Please sign in again.', 'error')
                return redirect(url_for('platform_login_view'))

            next_endpoint = (
                'platform_change_password_view'
                if completed_admin['must_change_password']
                else 'platform_dashboard'
            )

            return render_template(
                'platform_mfa_recovery_codes.html',
                recovery_codes=recovery_codes,
                next_endpoint=next_endpoint
            )

        setup = start_mfa_setup(admin['id'])
        return render_template(
            'platform_mfa_setup.html',
            setup=setup,
            admin=admin
        )


    @app.route('/platform/mfa/verify', methods=['GET', 'POST'])
    def platform_mfa_verify_view():
        admin = pending_platform_admin()
        if not admin:
            flash('Your pending sign-in expired. Please sign in again.', 'error')
            return redirect(url_for('platform_login_view'))

        if not admin['mfa_enabled']:
            return redirect(url_for('platform_mfa_setup_view'))

        if request.method == 'POST':
            identity = str(admin['id'])

            if platform_auth_is_locked('mfa', identity):
                flash(
                    'Too many invalid authenticator or recovery codes. '
                    'Please try again later.',
                    'error'
                )
                return redirect(url_for('platform_mfa_verify_view'))

            code = request.form.get('code', '').strip()

            verified = verify_platform_totp(admin['id'], code)
            if not verified:
                verified = verify_platform_recovery_code(admin['id'], code)

            if not verified:
                record_platform_auth_failure('mfa', identity)
                flash(
                    'The authenticator or recovery code was invalid or already used.',
                    'error'
                )
                return redirect(url_for('platform_mfa_verify_view'))

            clear_platform_auth_failures('mfa', identity)

            import time
            session['pending_platform_mfa_verified_at'] = int(time.time())

            completed_admin = complete_platform_login(admin['id'])
            if not completed_admin:
                flash('Sign-in could not be completed. Please sign in again.', 'error')
                return redirect(url_for('platform_login_view'))

            destination = (
                'platform_change_password_view'
                if completed_admin['must_change_password']
                else 'platform_dashboard'
            )
            return redirect(url_for(destination))

        return render_template('platform_mfa_verify.html', admin=admin)


    @app.route('/platform/change-password', methods=['GET', 'POST'])
    def platform_change_password_view():
        admin = current_platform_admin()
        if not admin:
            return redirect(url_for('platform_login_view'))

        if request.method == 'POST':
            password = request.form.get('password', '')
            confirm = request.form.get('confirm', '')

            if len(password) < 12:
                flash('Your platform password must contain at least 12 characters.', 'error')
            elif password != confirm:
                flash('The password fields do not match.', 'error')
            elif not set_platform_admin_password(admin['id'], password):
                flash('The password could not be updated. Please try again.', 'error')
            else:
                flash('Your platform password has been updated.', 'success')
                return redirect(url_for('platform_dashboard'))

        return render_template('platform_change_password.html', admin=admin)

    @app.post('/platform/logout')
    @platform_admin_required
    def platform_logout_view():
        platform_logout()
        return redirect(url_for('platform_login_view'))

    @app.get('/platform/dashboard')
    @platform_admin_required
    def platform_dashboard():
        stats = {
            'organisations': row("SELECT COUNT(*) AS total FROM organisations")['total'],
            'pending_organisations': row("SELECT COUNT(*) AS total FROM organisations WHERE status = 'pending'")['total'],
            'active_subscriptions': row("SELECT COUNT(*) AS total FROM subscriptions WHERE status = 'active'")['total'],
            'pending_payments': row("SELECT COUNT(*) AS total FROM subscription_payments WHERE status = 'pending'")['total']
        }
        organisations = rows(
            "SELECT id, name, code, status, contact_email, created_at "
            "FROM organisations ORDER BY created_at DESC LIMIT 10"
        )
        return render_template(
            'platform_dashboard.html',
            admin=current_platform_admin(),
            stats=stats,
            organisations=organisations
        )

    @app.post('/platform/subscription-plans/<int:plan_id>/edit')
    @platform_admin_required
    def platform_subscription_plan_edit(plan_id):
        db = get_db()
        plan = db.execute(
            "SELECT * FROM subscription_plans WHERE id = ?",
            (plan_id,)
        ).fetchone()

        if not plan:
            abort(404)

        name = (request.form.get('name') or '').strip()
        description = (request.form.get('description') or '').strip()
        amount_text = (request.form.get('amount') or '').strip()
        currency = (request.form.get('currency') or '').strip().upper()
        billing_interval = (
            request.form.get('billing_interval') or ''
        ).strip().lower()

        if not name or len(name) > 120:
            flash('Plan name is required and must be 120 characters or fewer.', 'error')
            return redirect(url_for('platform_subscriptions'))

        if len(description) > 1000:
            flash('Plan description must be 1,000 characters or fewer.', 'error')
            return redirect(url_for('platform_subscriptions'))

        try:
            amount = Decimal(amount_text)
            if not amount.is_finite() or amount <= 0 or amount > Decimal('999999999999.99'):
                raise InvalidOperation()
            amount = amount.quantize(Decimal('0.01'))
        except (InvalidOperation, ValueError):
            flash('Enter a valid plan price greater than zero.', 'error')
            return redirect(url_for('platform_subscriptions'))

        if not re.fullmatch(r'[A-Z]{3}', currency):
            flash('Currency must be a three-letter code, such as UGX.', 'error')
            return redirect(url_for('platform_subscriptions'))

        if billing_interval not in ('monthly', 'quarterly', 'annual'):
            flash('Choose a valid billing interval.', 'error')
            return redirect(url_for('platform_subscriptions'))

        def optional_limit(field_name):
            raw = (request.form.get(field_name) or '').strip()
            if not raw:
                return None
            value = int(raw)
            if value < 1 or value > 2147483647:
                raise ValueError()
            return value

        try:
            max_students = optional_limit('max_students')
            max_staff = optional_limit('max_staff')
            storage_limit_mb = optional_limit('storage_limit_mb')
        except ValueError:
            flash('Limits must be blank or positive whole numbers.', 'error')
            return redirect(url_for('platform_subscriptions'))

        is_active = 1 if request.form.get('is_active') == '1' else 0

        duplicate = db.execute(
            "SELECT id FROM subscription_plans WHERE name = ? AND id <> ?",
            (name, plan_id)
        ).fetchone()
        if duplicate:
            flash('Another plan already uses that name.', 'error')
            return redirect(url_for('platform_subscriptions'))

        actor = current_platform_admin()
        if not actor:
            abort(403)

        before = {
            'name': plan['name'],
            'description': plan['description'],
            'amount': str(plan['amount']),
            'currency': plan['currency'],
            'billing_interval': plan['billing_interval'],
            'max_students': plan['max_students'],
            'max_staff': plan['max_staff'],
            'storage_limit_mb': plan['storage_limit_mb'],
            'is_active': plan['is_active'],
        }
        after = {
            'name': name,
            'description': description,
            'amount': format(amount, '.2f'),
            'currency': currency,
            'billing_interval': billing_interval,
            'max_students': max_students,
            'max_staff': max_staff,
            'storage_limit_mb': storage_limit_mb,
            'is_active': is_active,
        }

        try:
            db.execute("""
                UPDATE subscription_plans
                SET name = ?, description = ?, amount = ?, currency = ?,
                    billing_interval = ?, max_students = ?, max_staff = ?,
                    storage_limit_mb = ?, is_active = ?
                WHERE id = ?
            """, (
                name, description, format(amount, '.2f'), currency,
                billing_interval, max_students, max_staff,
                storage_limit_mb, is_active, plan_id
            ))

            db.execute("""
                INSERT INTO platform_audit_logs
                    (actor_admin_id, action, target_type, target_id,
                     details, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                actor['id'],
                'subscription_plan_updated',
                'subscription_plan',
                str(plan_id),
                json.dumps(
                    {'before': before, 'after': after},
                    sort_keys=True,
                    default=str
                ),
                now()
            ))
            db.commit()
        except Exception:
            db.rollback()
            duplicate = db.execute(
                "SELECT id FROM subscription_plans WHERE name = ? AND id <> ?",
                (name, plan_id)
            ).fetchone()
            if duplicate:
                flash('Another plan already uses that name.', 'error')
                return redirect(url_for('platform_subscriptions'))
            raise

        flash('Subscription plan updated successfully.', 'success')
        return redirect(url_for('platform_subscriptions'))


    @app.get('/platform/subscriptions')
    @platform_admin_required
    def platform_subscriptions():
        plans = rows("""
            SELECT id, name, description, amount, currency,
                   billing_interval, max_students, max_staff,
                   storage_limit_mb, is_active, created_at
            FROM subscription_plans
            ORDER BY name
        """)

        subscriptions = rows("""
            SELECT
                o.id AS organisation_id,
                o.name AS organisation_name,
                o.code AS organisation_code,
                o.status AS organisation_status,
                s.id AS subscription_id,
                s.status AS subscription_status,
                s.starts_at,
                s.ends_at,
                s.grace_ends_at,
                s.created_at AS subscription_created_at,
                COALESCE(s.plan_name_snapshot, p.name) AS plan_name,
                COALESCE(s.amount_snapshot, p.amount) AS agreed_amount,
                COALESCE(s.currency_snapshot, p.currency) AS agreed_currency,
                COALESCE(
                    s.billing_interval_snapshot,
                    p.billing_interval
                ) AS agreed_billing_interval,
                s.discount_amount_snapshot,
                s.final_amount_snapshot
            FROM organisations o
            LEFT JOIN subscriptions s
                ON s.organisation_id = o.id
            LEFT JOIN subscription_plans p
                ON p.id = s.plan_id
            ORDER BY o.name, s.created_at DESC, s.id DESC
        """)

        return render_template(
            'platform_subscriptions.html',
            admin=current_platform_admin(),
            plans=plans,
            subscriptions=subscriptions
        )


    @app.get('/platform/payments')
    @platform_admin_required
    def platform_payments():
        allowed_statuses = {'pending', 'verified', 'rejected', 'failed'}
        status_filter = (request.args.get('status') or '').strip().lower()
        if status_filter not in allowed_statuses:
            status_filter = ''

        search = (request.args.get('q') or '').strip()[:100]

        try:
            page = max(1, int(request.args.get('page', '1')))
        except (TypeError, ValueError):
            page = 1

        per_page = 50
        conditions = []
        params = []

        if status_filter:
            conditions.append("sp.status = ?")
            params.append(status_filter)

        if search:
            pattern = f"%{search}%"
            conditions.append("""
                (
                    o.name LIKE ? OR o.code LIKE ?
                    OR sp.reference LIKE ?
                    OR sp.provider_transaction_id LIKE ?
                    OR sp.provider LIKE ?
                )
            """)
            params.extend([pattern] * 5)

        where_clause = (
            "WHERE " + " AND ".join(conditions)
            if conditions else ""
        )

        total = row(f"""
            SELECT COUNT(*) AS total
            FROM subscription_payments sp
            JOIN organisations o ON o.id = sp.organisation_id
            {where_clause}
        """, tuple(params))['total']

        total_pages = max(1, (total + per_page - 1) // per_page)
        page = min(page, total_pages)
        offset = (page - 1) * per_page

        payments = rows(f"""
            SELECT
                sp.id,
                sp.organisation_id,
                sp.subscription_id,
                sp.amount,
                sp.currency,
                sp.payment_method,
                sp.provider,
                sp.reference,
                sp.provider_transaction_id,
                sp.status,
                sp.submitted_at,
                sp.verified_at,
                o.name AS organisation_name,
                o.code AS organisation_code,
                s.status AS subscription_status,
                COALESCE(s.plan_name_snapshot, p.name) AS plan_name,
                a.full_name AS verifier_name,
                a.email AS verifier_email
            FROM subscription_payments sp
            JOIN organisations o
                ON o.id = sp.organisation_id
            LEFT JOIN subscriptions s
                ON s.id = sp.subscription_id
               AND s.organisation_id = sp.organisation_id
            LEFT JOIN subscription_plans p
                ON p.id = s.plan_id
            LEFT JOIN platform_admins a
                ON a.id = sp.verified_by
            {where_clause}
            ORDER BY sp.submitted_at DESC, sp.id DESC
            LIMIT ? OFFSET ?
        """, tuple(params) + (per_page, offset))

        payment_counts = {}
        for payment_status in allowed_statuses:
            payment_counts[payment_status] = row("""
                SELECT COUNT(*) AS total
                FROM subscription_payments
                WHERE status = ?
            """, (payment_status,))['total']

        return render_template(
            'platform_payments.html',
            admin=current_platform_admin(),
            payments=payments,
            payment_counts=payment_counts,
            status_filter=status_filter,
            search=search,
            page=page,
            total_pages=total_pages,
            total=total
        )

    @app.post('/platform/payments/<int:payment_id>/<action>')
    @platform_admin_required
    def platform_payment_action(payment_id, action):
        if action not in ('verify', 'reject'):
            abort(400)

        actor = current_platform_admin()
        if not actor:
            abort(403)

        db = get_db()
        timestamp = now()

        payment = row("""
            SELECT
                sp.id, sp.organisation_id, sp.subscription_id,
                sp.amount, sp.currency, sp.reference, sp.provider,
                sp.status AS payment_status,
                s.status AS subscription_status,
                s.billing_interval_snapshot,
                p.billing_interval AS current_plan_interval,
                s.plan_name_snapshot,
                o.name AS organisation_name
            FROM subscription_payments sp
            JOIN subscriptions s
              ON s.id = sp.subscription_id
             AND s.organisation_id = sp.organisation_id
            JOIN organisations o ON o.id = sp.organisation_id
            LEFT JOIN subscription_plans p ON p.id = s.plan_id
            WHERE sp.id = ?
        """, (payment_id,))

        if not payment:
            abort(404)

        if (
            payment['payment_status'] != 'pending'
            or payment['subscription_status'] != 'pending'
        ):
            flash(
                'No action was taken. This payment or its subscription '
                'is no longer pending.',
                'error',
            )
            return redirect(url_for('platform_payments'))

        try:
            if action == 'reject':
                payment_update = db.execute("""
                    UPDATE subscription_payments
                    SET status = 'rejected'
                    WHERE id = ? AND organisation_id = ?
                      AND status = 'pending'
                """, (payment_id, payment['organisation_id']))

                if payment_update.rowcount != 1:
                    raise RuntimeError("Payment status changed during rejection.")

                subscription_update = db.execute("""
                    UPDATE subscriptions
                    SET status = 'cancelled', updated_at = ?
                    WHERE id = ? AND organisation_id = ?
                      AND status = 'pending'
                """, (
                    timestamp,
                    payment['subscription_id'],
                    payment['organisation_id'],
                ))

                if subscription_update.rowcount != 1:
                    raise RuntimeError(
                        "Subscription status changed during rejection."
                    )

                audit_details = {
                    'organisation': payment['organisation_name'],
                    'reference': payment['reference'],
                    'amount': str(payment['amount']),
                    'currency': payment['currency'],
                    'decision': 'rejected',
                }
                db.execute("""
                    INSERT INTO platform_audit_logs
                        (actor_admin_id, action, target_type,
                         target_id, details, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (
                    actor['id'],
                    'subscription_payment_rejected',
                    'subscription_payment',
                    str(payment_id),
                    json.dumps(audit_details, sort_keys=True),
                    timestamp,
                ))
                db.commit()
                flash('Payment rejected. Its pending subscription was cancelled.', 'success')
                return redirect(url_for('platform_payments'))

            interval = (
                payment['billing_interval_snapshot']
                or payment['current_plan_interval']
            )
            months_by_interval = {
                'monthly': 1,
                'quarterly': 3,
                'annual': 12,
            }
            if interval not in months_by_interval:
                raise ValueError("The saved subscription billing interval is invalid.")

            setting = row("""
                SELECT setting_value
                FROM platform_settings
                WHERE setting_key = 'grace_period_days'
            """)
            grace_days = int(setting['setting_value']) if setting else 7
            if not 0 <= grace_days <= 365:
                raise ValueError("The configured grace period is outside 0–365 days.")

            current_time = datetime.fromisoformat(
                timestamp.replace('Z', '+00:00')
            ).astimezone(timezone.utc)
            start_time = current_time

            # A renewal starts after the current active paid period.
            current_subscription = row("""
                SELECT ends_at
                FROM subscriptions
                WHERE organisation_id = ?
                  AND status = 'active'
                  AND ends_at IS NOT NULL
                ORDER BY ends_at DESC, id DESC
                LIMIT 1
            """, (payment['organisation_id'],))

            if current_subscription and current_subscription['ends_at']:
                existing_end = datetime.fromisoformat(
                    current_subscription['ends_at'].replace('Z', '+00:00')
                )
                # Older subscription records may contain date-only or
                # timezone-naive values. Treat those as UTC explicitly.
                if existing_end.tzinfo is None:
                    existing_end = existing_end.replace(tzinfo=timezone.utc)
                else:
                    existing_end = existing_end.astimezone(timezone.utc)
                if existing_end > start_time:
                    start_time = existing_end

            months = months_by_interval[interval]
            month_index = start_time.month - 1 + months
            target_year = start_time.year + month_index // 12
            target_month = month_index % 12 + 1

            import calendar
            target_day = min(
                start_time.day,
                calendar.monthrange(target_year, target_month)[1],
            )
            end_time = start_time.replace(
                year=target_year,
                month=target_month,
                day=target_day,
            )
            grace_end_time = end_time + timedelta(days=grace_days)

            starts_at = start_time.isoformat().replace('+00:00', 'Z')
            ends_at = end_time.isoformat().replace('+00:00', 'Z')
            grace_ends_at = grace_end_time.isoformat().replace('+00:00', 'Z')

            payment_update = db.execute("""
                UPDATE subscription_payments
                SET status = 'verified',
                    verified_by = ?,
                    verified_at = ?
                WHERE id = ? AND organisation_id = ?
                  AND status = 'pending'
            """, (
                actor['id'], timestamp, payment_id,
                payment['organisation_id'],
            ))
            if payment_update.rowcount != 1:
                raise RuntimeError("Payment status changed during verification.")

            subscription_update = db.execute("""
                UPDATE subscriptions
                SET status = 'active',
                    starts_at = ?,
                    ends_at = ?,
                    grace_ends_at = ?,
                    updated_at = ?
                WHERE id = ? AND organisation_id = ?
                  AND status = 'pending'
            """, (
                starts_at, ends_at, grace_ends_at, timestamp,
                payment['subscription_id'], payment['organisation_id'],
            ))
            if subscription_update.rowcount != 1:
                raise RuntimeError(
                    "Subscription status changed during verification."
                )

            audit_details = {
                'organisation': payment['organisation_name'],
                'reference': payment['reference'],
                'amount': str(payment['amount']),
                'currency': payment['currency'],
                'billing_interval': interval,
                'starts_at': starts_at,
                'ends_at': ends_at,
                'grace_ends_at': grace_ends_at,
                'grace_period_days': grace_days,
            }
            db.execute("""
                INSERT INTO platform_audit_logs
                    (actor_admin_id, action, target_type,
                     target_id, details, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                actor['id'],
                'subscription_payment_verified',
                'subscription_payment',
                str(payment_id),
                json.dumps(audit_details, sort_keys=True),
                timestamp,
            ))
            db.commit()

        except Exception:
            db.rollback()
            raise

        flash(
            'Payment verified and subscription activated successfully.',
            'success',
        )
        return redirect(url_for('platform_payments'))


    @app.get('/platform/organisations')
    @platform_admin_required
    def platform_organisations():
        organisations = rows("SELECT * FROM organisations ORDER BY created_at DESC")
        return render_template(
            'platform_organisations.html',
            admin=current_platform_admin(),
            organisations=organisations
        )


    @app.get('/platform/organisations/<int:organisation_id>')
    @platform_admin_required
    def platform_organisation_detail(organisation_id):
        organisation = row(
            "SELECT * FROM organisations WHERE id = ?",
            (organisation_id,)
        )
        if not organisation:
            abort(404)

        owner = row(
            """
            SELECT u.id, u.full_name, u.email, u.phone, u.role,
                   u.is_active, u.must_change_password, u.created_at
            FROM organisation_owners own
            JOIN users u
              ON u.id = own.user_id
             AND u.organisation_id = own.organisation_id
            WHERE own.organisation_id = ?
            """,
            (organisation_id,)
        )

        administrators = rows(
            """
            SELECT id, full_name, email, phone, role, is_active,
                   must_change_password, created_at
            FROM users
            WHERE organisation_id = ? AND role = 'admin'
            ORDER BY id
            """,
            (organisation_id,)
        )

        invitation = None
        invitation_status = "No invitation recorded"

        if owner:
            invitation = row(
                """
                SELECT created_at, expires_at, used_at, revoked_at
                FROM organisation_owner_invitations
                WHERE organisation_id = ? AND user_id = ?
                ORDER BY id DESC
                LIMIT 1
                """,
                (organisation_id, owner["id"])
            )

        if invitation:
            if invitation["used_at"]:
                invitation_status = "Completed"
            elif invitation["revoked_at"]:
                invitation_status = "Revoked"
            elif invitation["expires_at"] <= now():
                invitation_status = "Expired"
            else:
                invitation_status = "Invitation pending"

        return render_template(
            "platform_organisation_detail.html",
            admin=current_platform_admin(),
            organisation=organisation,
            owner=owner,
            administrators=administrators,
            invitation=invitation,
            invitation_status=invitation_status,
        )

    @app.get('/platform/administrators')
    @platform_admin_required
    def platform_administrators():
        administrators = rows("""
            SELECT id, full_name, email, is_active, must_change_password,
                   mfa_enabled, created_at, last_login_at
            FROM platform_admins
            ORDER BY full_name, id
        """)
        return render_template(
            'platform_administrators.html',
            admin=current_platform_admin(),
            administrators=administrators
        )

    @app.post('/platform/administrators/<int:admin_id>/<action>')
    @platform_admin_required
    def platform_administrator_action(admin_id, action):
        if action not in ('activate', 'deactivate'):
            abort(400)

        actor = current_platform_admin()
        if not actor:
            abort(403)

        if action == 'deactivate' and int(actor['id']) == admin_id:
            flash("You cannot deactivate your own account.", 'error')
            return redirect(url_for('platform_administrators'))

        db = get_db()
        timestamp = now()

        target = row(
            "SELECT id, full_name, email, is_active FROM platform_admins WHERE id=?",
            (admin_id,)
        )
        if not target:
            abort(404)

        if action == 'deactivate':
            # The conditional update protects the last active account.
            cursor = db.execute("""
                UPDATE platform_admins
                SET is_active = 0
                WHERE id = ?
                  AND is_active = 1
                  AND (SELECT COUNT(*) FROM platform_admins
                       WHERE is_active = 1) > 1
            """, (admin_id,))
        else:
            cursor = db.execute("""
                UPDATE platform_admins
                SET is_active = 1
                WHERE id = ? AND is_active = 0
            """, (admin_id,))

        if cursor.rowcount != 1:
            db.rollback()
            flash(
                "No account change was made. The account may already have "
                "that status, or it may be the last active administrator.",
                'error'
            )
            return redirect(url_for('platform_administrators'))

        if action == 'deactivate':
            db.execute(
                "DELETE FROM platform_sessions WHERE admin_id = ?",
                (admin_id,)
            )

        db.execute("""
            INSERT INTO platform_audit_logs
                (actor_admin_id, action, target_type, target_id, details, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            actor['id'],
            f'platform_admin_{action}d',
            'platform_admin',
            str(admin_id),
            f"{target['full_name']} ({target['email']})",
            timestamp
        ))
        db.commit()

        flash(
            f"Administrator account {action}d successfully.",
            'success'
        )
        return redirect(url_for('platform_administrators'))

    @app.get('/platform/audit')
    @platform_admin_required
    def platform_audit():
        search = (request.args.get('q') or '').strip()[:100]

        try:
            page = max(1, int(request.args.get('page', '1')))
        except (TypeError, ValueError):
            page = 1

        per_page = 50
        offset = (page - 1) * per_page

        where_clause = ""
        params = ()
        if search:
            pattern = f"%{search}%"
            where_clause = """
                WHERE l.action LIKE ?
                   OR l.target_type LIKE ?
                   OR l.target_id LIKE ?
                   OR l.details LIKE ?
                   OR a.email LIKE ?
                   OR a.full_name LIKE ?
            """
            params = (pattern, pattern, pattern, pattern, pattern, pattern)

        total = row(f"""
            SELECT COUNT(*) AS total
            FROM platform_audit_logs l
            LEFT JOIN platform_admins a ON a.id = l.actor_admin_id
            {where_clause}
        """, params)['total']

        total_pages = max(1, (total + per_page - 1) // per_page)
        page = min(page, total_pages)
        offset = (page - 1) * per_page

        entries = rows(f"""
            SELECT l.id, l.action, l.target_type, l.target_id,
                   l.details, l.created_at,
                   a.full_name AS actor_name, a.email AS actor_email
            FROM platform_audit_logs l
            LEFT JOIN platform_admins a ON a.id = l.actor_admin_id
            {where_clause}
            ORDER BY l.created_at DESC, l.id DESC
            LIMIT ? OFFSET ?
        """, params + (per_page, offset))

        return render_template(
            'platform_audit.html',
            admin=current_platform_admin(),
            entries=entries,
            search=search,
            page=page,
            total_pages=total_pages,
            total=total
        )

    @app.post('/platform/organisations/<int:organisation_id>/<action>')
    @platform_admin_required
    def platform_organisation_action(organisation_id, action):
        transitions = {
            'approve': ('pending', 'active'),
            'reject': ('pending', 'rejected'),
            'suspend': ('active', 'suspended'),
            'reactivate': ('suspended', 'active'),
        }
        if action not in transitions:
            abort(400)

        expected, new_status = transitions[action]
        db = get_db()

        organisation = row(
            "SELECT id, name, status FROM organisations WHERE id=?",
            (organisation_id,)
        )
        if not organisation:
            abort(404)

        if organisation['status'] != expected:
            flash("Invalid organisation status transition.", 'error')
            return redirect(url_for('platform_organisations'))

        invitation_url = None
        token = None
        timestamp = now()
        admin = current_platform_admin()

        if action == 'approve':
            # Invitation links must use an explicitly configured trusted URL.
            base_url = (current_app.config.get('PUBLIC_BASE_URL') or '').strip()
            try:
                parsed = urlsplit(base_url)
                hostname = (parsed.hostname or '').lower()
                valid_url = (
                    parsed.scheme in ('https', 'http')
                    and bool(hostname)
                    and not parsed.username
                    and not parsed.password
                    and not parsed.query
                    and not parsed.fragment
                )
                if parsed.scheme == 'http':
                    valid_url = valid_url and (
                        current_app.config.get('APP_ENV') != 'production'
                        and hostname in ('localhost', '127.0.0.1', '::1')
                    )
                elif parsed.scheme != 'https':
                    valid_url = False

                # Accessing port also detects malformed port values.
                _ = parsed.port
            except ValueError:
                valid_url = False

            if not valid_url:
                flash(
                    "Approval is blocked: configure a valid trusted public HTTPS URL first.",
                    'error'
                )
                return redirect(url_for('platform_organisations'))

            owners = rows(
                """
                SELECT u.id, u.organisation_id, u.role, u.is_active
                FROM organisation_owners own
                JOIN users u
                  ON u.id = own.user_id
                 AND u.organisation_id = own.organisation_id
                WHERE own.organisation_id = ?
                """,
                (organisation_id,)
            )

            if (
                len(owners) != 1
                or owners[0]['role'] != 'admin'
                or owners[0]['is_active'] != 0
            ):
                flash(
                    "Approval is blocked: the organisation must have exactly one linked inactive owner account.",
                    'error'
                )
                return redirect(url_for('platform_organisations'))

            owner = owners[0]
            token = secrets.token_urlsafe(32)
            token_hash = hashlib.sha256(token.encode('utf-8')).hexdigest()
            expires_at = (
                datetime.now(timezone.utc) + timedelta(hours=48)
            ).replace(microsecond=0).isoformat().replace('+00:00', 'Z')

        try:
            if action in ('reject', 'suspend'):
                db.execute(
                    """
                    UPDATE organisation_owner_invitations
                    SET revoked_at = ?
                    WHERE organisation_id = ?
                      AND used_at IS NULL
                      AND revoked_at IS NULL
                    """,
                    (timestamp, organisation_id)
                )

            if action == 'approve':
                changed = db.execute(
                    """
                    UPDATE organisations
                    SET status = ?, approved_at = ?, approved_by = ?
                    WHERE id = ? AND status = ?
                    """,
                    (
                        new_status, timestamp, admin['id'],
                        organisation_id, expected
                    )
                )

                if changed.rowcount != 1:
                    raise RuntimeError("Organisation approval lost a concurrent status race.")

                db.execute(
                    """
                    UPDATE organisation_owner_invitations
                    SET revoked_at = ?
                    WHERE organisation_id = ?
                      AND used_at IS NULL
                      AND revoked_at IS NULL
                    """,
                    (timestamp, organisation_id)
                )

                db.execute(
                    """
                    INSERT INTO organisation_owner_invitations
                        (organisation_id, user_id, token_hash, created_by,
                         created_at, expires_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        organisation_id, owner['id'], token_hash,
                        admin['id'], timestamp, expires_at
                    )
                )

                db.execute(
                    """
                    INSERT INTO platform_audit_logs
                        (actor_admin_id, action, target_type, target_id,
                         details, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        admin['id'], 'organisation_approve',
                        'organisation', str(organisation_id),
                        f"{organisation['name']}: pending -> active",
                        timestamp
                    )
                )

                db.execute(
                    """
                    INSERT INTO platform_audit_logs
                        (actor_admin_id, action, target_type, target_id,
                         details, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        admin['id'], 'owner_invitation_created',
                        'organisation_owner', str(owner['id']),
                        f"Organisation {organisation_id}; expires {expires_at}",
                        timestamp
                    )
                )

                invitation_url = (
                    base_url.rstrip('/')
                    + url_for('setup_owner_password')
                    + '#'
                    + token
                )

            else:
                if action == 'suspend':
                    changed = db.execute(
                        """
                        UPDATE organisations
                        SET status = ?, suspended_at = ?
                        WHERE id = ? AND status = ?
                        """,
                        (new_status, timestamp, organisation_id, expected)
                    )
                elif action == 'reactivate':
                    changed = db.execute(
                        """
                        UPDATE organisations
                        SET status = ?, suspended_at = NULL
                        WHERE id = ? AND status = ?
                        """,
                        (new_status, organisation_id, expected)
                    )
                else:
                    changed = db.execute(
                        """
                        UPDATE organisations
                        SET status = ?
                        WHERE id = ? AND status = ?
                        """,
                        (new_status, organisation_id, expected)
                    )

                if changed.rowcount != 1:
                    raise RuntimeError("Organisation status transition lost a concurrent update.")

                db.execute(
                    """
                    INSERT INTO platform_audit_logs
                        (actor_admin_id, action, target_type, target_id,
                         details, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        admin['id'], f'organisation_{action}',
                        'organisation', str(organisation_id),
                        f"{organisation['name']}: {expected} -> {new_status}",
                        timestamp
                    )
                )

            db.commit()

        except Exception:
            db.rollback()
            raise

        if action == 'approve':
            return render_template(
                'platform_owner_invitation.html',
                organisation=organisation,
                invitation_url=invitation_url,
                expires_at=expires_at
            )

        flash(f"{organisation['name']} is now {new_status}.", 'success')
        return redirect(url_for('platform_organisations'))


    @app.route('/register', methods=['GET', 'POST'])
    def register_organisation():
        if request.method == 'GET':
            return render_template('register.html')

        organisation_name = request.form.get('organisation_name', '').strip()
        contact_name = request.form.get('contact_name', '').strip()
        email = request.form.get('email', '').strip().lower()
        phone = request.form.get('phone', '').strip()


        if not organisation_name or not contact_name or not email:
            flash('Complete all required organisation and contact fields.', 'error')
            return render_template('register.html')

        if len(organisation_name) > 150 or len(contact_name) > 150:
            flash('Organisation and contact names must be 150 characters or fewer.', 'error')
            return render_template('register.html')

        if not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+', email):
            flash('Enter a valid email address.', 'error')
            return render_template('register.html')

        db = get_db()
        try:
            organisation_code = None
            for _ in range(10):
                candidate = 'ORG-' + secrets.token_hex(5).upper()
                if not row(
                    'SELECT id FROM organisations WHERE code=?',
                    (candidate,)
                ):
                    organisation_code = candidate
                    break

            if not organisation_code:
                raise RuntimeError('Could not generate a unique organisation code.')

            timestamp = now()
            db.execute(
                """
                INSERT INTO organisations
                    (name, code, status, contact_name, contact_email,
                     contact_phone, created_at)
                VALUES (?, ?, 'pending', ?, ?, ?, ?)
                """,
                (
                    organisation_name, organisation_code, contact_name,
                    email, phone or None, timestamp
                )
            )

            organisation = row(
                'SELECT id FROM organisations WHERE code=?',
                (organisation_code,)
            )
            if not organisation:
                raise RuntimeError('Organisation creation could not be verified.')

            organisation_id = organisation['id']
            db.execute(
                """
                INSERT INTO users
                    (organisation_id, full_name, email, phone, password_hash,
                     role, is_active, must_change_password, created_at)
                VALUES (?, ?, ?, ?, ?, 'admin', 0, 0, ?)
                """,
                (
                    organisation_id, contact_name, email, phone or None,
                    generate_password_hash(secrets.token_urlsafe(48)), timestamp
                )
            )

            owner = row(
                'SELECT id FROM users WHERE organisation_id=? AND email=?',
                (organisation_id, email)
            )
            if not owner:
                raise RuntimeError('Organisation owner creation could not be verified.')

            db.execute(
                """
                INSERT INTO organisation_owners
                    (organisation_id, user_id, created_at)
                VALUES (?, ?, ?)
                """,
                (organisation_id, owner['id'], timestamp)
            )
            db.commit()
        except Exception:
            db.rollback()
            raise

        return render_template(
            'registration_submitted.html',
            organisation_name=organisation_name,
            organisation_code=organisation_code
        )

    @app.route('/setup-owner', methods=['GET', 'POST'])
    def setup_owner_password():
        generic_error = (
            "This invitation is invalid or is no longer available. "
            "Please contact your organisation representative."
        )

        if request.method == 'GET':
            return render_template(
                'setup_owner_password.html',
                submitted_token='',
                setup_error=''
            )

        token = (request.form.get('token') or '').strip()
        valid_token = bool(token) and len(token) <= 512
        token_hash = (
            hashlib.sha256(token.encode('utf-8')).hexdigest()
            if valid_token else None
        )
        identity = token_hash or 'invalid-token'

        if owner_invitation_is_locked(identity):
            return render_template(
                'setup_owner_password.html',
                submitted_token='',
                setup_error=generic_error
            ), 429

        if not valid_token:
            record_owner_invitation_failure(identity)
            return render_template(
                'setup_owner_password.html',
                submitted_token='',
                setup_error=generic_error
            ), 400

        timestamp = now()
        invitation = row(
            """
            SELECT
                i.id AS invitation_id,
                i.organisation_id,
                i.user_id,
                u.role,
                u.is_active
            FROM organisation_owner_invitations i
            JOIN organisations o
              ON o.id = i.organisation_id
            JOIN organisation_owners own
              ON own.organisation_id = i.organisation_id
             AND own.user_id = i.user_id
            JOIN users u
              ON u.id = i.user_id
             AND u.organisation_id = i.organisation_id
            WHERE i.token_hash = ?
              AND i.used_at IS NULL
              AND i.revoked_at IS NULL
              AND i.expires_at > ?
              AND o.status = 'active'
            """,
            (token_hash, timestamp)
        )

        if (
            not invitation
            or invitation['role'] != 'admin'
            or invitation['is_active'] != 0
        ):
            record_owner_invitation_failure(identity)
            return render_template(
                'setup_owner_password.html',
                submitted_token='',
                setup_error=generic_error
            ), 400

        password = request.form.get('password') or ''
        confirmation = request.form.get('confirm_password') or ''

        if len(password) < 12:
            return render_template(
                'setup_owner_password.html',
                submitted_token=token,
                setup_error='Password must contain at least 12 characters.'
            ), 400

        if password != confirmation:
            return render_template(
                'setup_owner_password.html',
                submitted_token=token,
                setup_error='The passwords do not match.'
            ), 400

        db = get_db()
        password_hash = generate_password_hash(password)

        try:
            changed_user = db.execute(
                """
                UPDATE users
                SET password_hash = ?,
                    is_active = 1,
                    must_change_password = 0
                WHERE id = ?
                  AND organisation_id = ?
                  AND role = 'admin'
                  AND is_active = 0
                  AND EXISTS (
                      SELECT 1 FROM organisations
                      WHERE id = ? AND status = 'active'
                  )
                  AND EXISTS (
                      SELECT 1 FROM organisation_owners
                      WHERE organisation_id = ? AND user_id = ?
                  )
                """,
                (
                    password_hash,
                    invitation['user_id'],
                    invitation['organisation_id'],
                    invitation['organisation_id'],
                    invitation['organisation_id'],
                    invitation['user_id']
                )
            )

            if changed_user.rowcount != 1:
                db.rollback()
                record_owner_invitation_failure(identity)
                return render_template(
                    'setup_owner_password.html',
                    submitted_token='',
                    setup_error=generic_error
                ), 400

            consumed = db.execute(
                """
                UPDATE organisation_owner_invitations
                SET used_at = ?
                WHERE id = ?
                  AND token_hash = ?
                  AND used_at IS NULL
                  AND revoked_at IS NULL
                  AND expires_at > ?
                """,
                (
                    timestamp,
                    invitation['invitation_id'],
                    token_hash,
                    timestamp
                )
            )

            if consumed.rowcount != 1:
                db.rollback()
                record_owner_invitation_failure(identity)
                return render_template(
                    'setup_owner_password.html',
                    submitted_token='',
                    setup_error=generic_error
                ), 400

            db.execute(
                """
                INSERT INTO platform_audit_logs
                    (actor_admin_id, action, target_type, target_id,
                     details, created_at)
                VALUES (NULL, ?, ?, ?, ?, ?)
                """,
                (
                    'organisation_owner_password_set',
                    'organisation_owner',
                    str(invitation['user_id']),
                    (
                        f"Organisation {invitation['organisation_id']}; "
                        f"invitation {invitation['invitation_id']}"
                    ),
                    timestamp
                )
            )

            clear_owner_invitation_failures(identity, commit=False, include_ip_wide=False)
            db.commit()

        except Exception:
            db.rollback()
            raise

        flash(
            'Your password has been set. You can now sign in.',
            'success'
        )
        return redirect(url_for('login_view'))

    @app.route('/login',methods=['GET','POST'])
    def login_view():
        if request.method=='POST':
            user=login(
                request.form.get('organisation_code', ''),
                request.form.get('email', ''),
                request.form.get('password', '')
            )
            if not user: flash('Sign-in failed. Check your credentials or ask an administrator to activate your account.','error')
            else:
                login_user(user); audit(user['id'],'login','user',str(user['id']))
                return redirect(url_for('change_password') if user['must_change_password'] else request.args.get('next') or url_for('dashboard'))
        return render_template('login.html')
    @app.get('/logout')
    def logout():
        logout_user()
        return redirect(url_for('home'))
    @app.route('/change-password',methods=['GET','POST'])
    @role_required('admin','teacher','student')
    def change_password():
        if request.method=='POST':
            p=request.form.get('password',''); confirm=request.form.get('confirm','')
            if len(p)<8 or p!=confirm: flash('Use at least 8 characters and make both password fields match.','error')
            else: set_password(current_user()['id'],p); flash('Password updated.','success'); return redirect(url_for('dashboard'))
        return render_template('change_password.html')
    @app.get('/dashboard')
    @role_required('admin','teacher','student')
    def dashboard():
        u = current_user()
        profile = row(
            'SELECT sp.*,c.name class_name,c.level '
            'FROM student_profiles sp JOIN classes c ON c.id=sp.class_id '
            'WHERE sp.user_id=?',
            (u['id'],)
        )

        if u['role'] == 'student':
            upcoming = rows(
                "SELECT l.*,c.name class_name,s.name subject_name "
                "FROM lessons l JOIN classes c ON c.id=l.class_id "
                "JOIN subjects s ON s.id=l.subject_id "
                "WHERE l.class_id=? AND l.status<>'Cancelled' "
                "ORDER BY l.starts_at LIMIT 5",
                (profile['class_id'],)
            )
            notices = rows(
                "SELECT * FROM announcements "
                "WHERE (target_level IS NULL OR target_level=? OR target_class_id=?) "
                "AND (expires_at IS NULL OR expires_at>=?) "
                "ORDER BY publish_at DESC LIMIT 5",
                (profile['level'], profile['class_id'], now())
            )
            tests = rows(
                "SELECT t.*,c.name class_name,s.name subject_name "
                "FROM tests t JOIN classes c ON c.id=t.class_id "
                "JOIN subjects s ON s.id=t.subject_id "
                "WHERE t.class_id=? ORDER BY t.closes_at LIMIT 5",
                (profile['class_id'],)
            )
            released_results = rows(
                """
                SELECT
                    s.id AS submission_id,
                    t.title,
                    t.max_marks,
                    su.name AS subject_name,
                    sr.released_at,
                    COALESCE(mt.total_awarded, 0) AS marks_awarded
                FROM submissions s
                JOIN submission_releases sr
                  ON sr.submission_id=s.id
                 AND sr.organisation_id=s.organisation_id
                JOIN tests t
                  ON t.id=s.test_id
                 AND t.organisation_id=s.organisation_id
                JOIN subjects su
                  ON su.id=t.subject_id
                 AND su.organisation_id=t.organisation_id
                LEFT JOIN (
                    SELECT submission_id, organisation_id,
                           SUM(marks_awarded) AS total_awarded
                    FROM marks
                    GROUP BY submission_id, organisation_id
                ) mt
                  ON mt.submission_id=s.id
                 AND mt.organisation_id=s.organisation_id
                WHERE s.student_id=?
                  AND s.organisation_id=?
                  AND s.status='Submitted'
                ORDER BY sr.released_at DESC
                LIMIT 10
                """,
                (u['id'], u['organisation_id'])
            )
            resources = rows(
                "SELECT r.*,c.name class_name,s.name subject_name "
                "FROM resources r JOIN classes c ON c.id=r.class_id "
                "JOIN subjects s ON s.id=r.subject_id "
                "WHERE r.class_id=? AND r.archived=0 "
                "ORDER BY r.created_at DESC LIMIT 6",
                (profile['class_id'],)
            )
            return render_template(
                'student_dashboard.html',
                profile=profile,
                upcoming=upcoming,
                notices=notices,
                tests=tests,
                released_results=released_results,
                resources=resources
            )

        lessons = rows(
            'SELECT l.*,c.name class_name,s.name subject_name '
            'FROM lessons l JOIN classes c ON c.id=l.class_id '
            'JOIN subjects s ON s.id=l.subject_id '
            'ORDER BY l.starts_at LIMIT 6'
        )

        stats = {
            'marking': row(
                "SELECT COUNT(*) n FROM submissions WHERE status='Submitted'"
            )['n']
        }
        pending = []

        if u['role'] == 'admin':
            stats.update({
                'students': row(
                    "SELECT COUNT(*) n FROM users WHERE role='student'"
                )['n'],
                'pending': row(
                    "SELECT COUNT(*) n FROM payments WHERE status='Pending'"
                )['n'],
                'approved': row(
                    "SELECT COUNT(*) n FROM payments WHERE status='Approved/Paid'"
                )['n']
            })
            pending = rows(
                "SELECT p.*,u.full_name,c.name class_name "
                "FROM payments p JOIN users u ON u.id=p.student_id "
                "LEFT JOIN student_profiles sp ON sp.user_id=u.id "
                "LEFT JOIN classes c ON c.id=sp.class_id "
                "WHERE p.status='Pending' ORDER BY p.id DESC LIMIT 8"
            )

        return render_template(
            'staff_dashboard.html',
            stats=stats,
            pending=pending,
            lessons=lessons
        )

    @app.get('/billing')
    @admin_required
    def organisation_billing():
        organisation_id = current_user()['organisation_id']

        plans = rows("""
            SELECT id, name, description, amount, currency,
                   billing_interval, max_students, max_staff,
                   storage_limit_mb
            FROM subscription_plans
            WHERE is_active = 1
            ORDER BY amount, name
        """)

        subscriptions = rows("""
            SELECT
                s.id, s.status, s.starts_at, s.ends_at,
                s.grace_ends_at, s.created_at,
                COALESCE(s.plan_name_snapshot, p.name) AS plan_name,
                COALESCE(s.amount_snapshot, p.amount) AS agreed_amount,
                COALESCE(s.currency_snapshot, p.currency) AS agreed_currency,
                COALESCE(s.billing_interval_snapshot, p.billing_interval)
                    AS agreed_billing_interval,
                s.discount_amount_snapshot,
                s.final_amount_snapshot
            FROM subscriptions s
            LEFT JOIN subscription_plans p ON p.id = s.plan_id
            WHERE s.organisation_id = ?
            ORDER BY s.created_at DESC, s.id DESC
        """, (organisation_id,))

        subscription_payments = rows("""
            SELECT id, subscription_id, amount, currency, payment_method,
                   provider, reference, status, submitted_at, verified_at
            FROM subscription_payments
            WHERE organisation_id = ?
            ORDER BY submitted_at DESC, id DESC
        """, (organisation_id,))

        current_terms = row("""
            SELECT t.version, t.terms_text, t.published_at, a.accepted_at
            FROM platform_terms_versions t
            LEFT JOIN organisation_terms_acceptances a
              ON a.terms_version = t.version
             AND a.organisation_id = ?
            WHERE t.is_current = 1
            LIMIT 1
        """, (organisation_id,))

        return render_template(
            'organisation_billing.html',
            plans=plans,
            subscriptions=subscriptions,
            subscription_payments=subscription_payments,
            current_terms=current_terms,
        )

    @app.post('/billing/subscribe')
    @admin_required
    def organisation_submit_subscription():
        user = current_user()
        organisation_id = user['organisation_id']
        provider = (request.form.get('provider') or '').strip()
        reference = (request.form.get('reference') or '').strip()
        plan_id_text = (request.form.get('plan_id') or '').strip()

        if not provider or len(provider) > 120:
            flash('Enter a payment provider or channel (maximum 120 characters).', 'error')
            return redirect(url_for('organisation_billing'))

        if not reference or len(reference) > 160:
            flash('Enter a valid payment transaction reference (maximum 160 characters).', 'error')
            return redirect(url_for('organisation_billing'))

        try:
            plan_id = int(plan_id_text)
        except (TypeError, ValueError):
            flash('Select a valid subscription plan.', 'error')
            return redirect(url_for('organisation_billing'))

        plan = row("""
            SELECT id, name, amount, currency, billing_interval
            FROM subscription_plans
            WHERE id = ? AND is_active = 1
        """, (plan_id,))

        if not plan:
            flash('That subscription plan is unavailable. Please select an active plan.', 'error')
            return redirect(url_for('organisation_billing'))

        db = get_db()
        timestamp = now()

        try:
            subscription_cursor = db.execute("""
                INSERT INTO subscriptions (
                    organisation_id, plan_id, status,
                    created_at, updated_at,
                    plan_name_snapshot, amount_snapshot,
                    currency_snapshot, billing_interval_snapshot,
                    discount_amount_snapshot, final_amount_snapshot
                )
                VALUES (?, ?, 'pending', ?, ?, ?, ?, ?, ?, 0, ?)
                RETURNING id
            """, (
                organisation_id,
                plan['id'],
                timestamp,
                timestamp,
                plan['name'],
                plan['amount'],
                plan['currency'],
                plan['billing_interval'],
                plan['amount'],
            ))
            subscription_id = subscription_cursor.fetchone()['id']

            db.execute("""
                INSERT INTO subscription_payments (
                    organisation_id, subscription_id, amount, currency,
                    payment_method, provider, reference, status, submitted_at
                )
                VALUES (?, ?, ?, ?, 'manual', ?, ?, 'pending', ?)
            """, (
                organisation_id,
                subscription_id,
                plan['amount'],
                plan['currency'],
                provider,
                reference,
                timestamp,
            ))

            audit(
                user['id'],
                'subscription_payment_submitted',
                'subscription',
                str(subscription_id),
                f"Plan: {plan['name']}; provider: {provider}; reference: {reference}",
            )
            db.commit()

        except Exception:
            db.rollback()
            duplicate = row(
                "SELECT id FROM subscription_payments WHERE reference = ?",
                (reference,),
            )
            if duplicate:
                flash('That payment reference has already been submitted. Check the reference and try again.', 'error')
                return redirect(url_for('organisation_billing'))
            raise

        flash(
            'Your subscription payment details have been submitted. '
            'Your subscription will remain pending until the Platform Super Admin verifies payment.',
            'success',
        )
        return redirect(url_for('organisation_billing'))


    @app.get('/students')
    @admin_required
    def students():
        viewing_hidden = request.args.get('view') == 'hidden'
        hidden_filter = 1 if viewing_hidden else 0

        student_rows = rows("""
            SELECT u.*, sp.admission_no, c.name AS class_name,
                   c.level, p.status AS payment_status,
                   p.reference
            FROM users u
            LEFT JOIN student_profiles sp ON sp.user_id = u.id
            LEFT JOIN classes c ON c.id = sp.class_id
            LEFT JOIN payments p ON p.id = (
                SELECT id FROM payments
                WHERE student_id = u.id
                ORDER BY id DESC LIMIT 1
            )
            WHERE u.role = 'student'
              AND u.is_hidden = ?
            ORDER BY u.full_name
        """, (hidden_filter,))

        hidden_count = row("""
            SELECT COUNT(*) AS total
            FROM users
            WHERE role = 'student' AND is_hidden = 1
        """)['total']

        return render_template(
            'students.html',
            students=student_rows,
            classes=rows("SELECT id, level, name FROM classes ORDER BY id"),
            viewing_hidden=viewing_hidden,
            hidden_count=hidden_count
        )

    @app.post('/students/register')
    @admin_required
    def register_student():
        full_name = request.form.get('full_name', '').strip()
        email = request.form.get('email', '').strip().lower()
        phone = request.form.get('phone', '').strip()
        guardian_contact = request.form.get('guardian_contact', '').strip()
        admission_no = request.form.get('admission_no', '').strip()
        reference = request.form.get('reference', '').strip()
        password = request.form.get('temporary_password', '')
        amount_text = request.form.get('amount', '').strip()

        try:
            class_id = int(request.form.get('class_id', ''))
        except (TypeError, ValueError):
            class_id = None

        if not full_name or len(full_name) > 120:
            flash('Enter the student?s full name (maximum 120 characters).', 'error')
            return redirect(url_for('students'))

        if not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+', email):
            flash('Enter a valid student email address.', 'error')
            return redirect(url_for('students'))

        if not phone or len(phone) > 40:
            flash('Enter a valid student phone number.', 'error')
            return redirect(url_for('students'))

        if not admission_no or len(admission_no) > 50:
            flash('Enter a valid admission number.', 'error')
            return redirect(url_for('students'))

        if len(guardian_contact) > 40:
            flash('Guardian contact is too long.', 'error')
            return redirect(url_for('students'))

        if not reference or len(reference) > 100:
            flash('Enter the payment reference.', 'error')
            return redirect(url_for('students'))

        if not re.fullmatch(r'\d+(?:\.\d{1,2})?', amount_text):
            flash('Enter a valid payment amount in UGX.', 'error')
            return redirect(url_for('students'))

        amount = float(amount_text)
        if amount <= 0:
            flash('Payment amount must be greater than zero.', 'error')
            return redirect(url_for('students'))

        if len(password) < 8 or len(password) > 128:
            flash('Temporary password must contain 8?128 characters.', 'error')
            return redirect(url_for('students'))

        db = get_db()
        organisation_id = current_user()["organisation_id"]

        if not row(
            "SELECT id FROM classes WHERE id = ? AND organisation_id = ?",
            (class_id, organisation_id)
        ):
            flash('Select a valid class.', 'error')
            return redirect(url_for('students'))

        if row(
            "SELECT id FROM users WHERE lower(email) = lower(?) AND organisation_id = ?",
            (email, organisation_id)
        ):
            flash('That email address is already registered.', 'error')
            return redirect(url_for('students'))

        if row(
            "SELECT user_id FROM student_profiles WHERE lower(admission_no) = lower(?) AND organisation_id = ?",
            (admission_no, organisation_id)
        ):
            flash('That admission number is already in use.', 'error')
            return redirect(url_for('students'))

        if row(
            "SELECT id FROM payments WHERE lower(reference) = lower(?) AND organisation_id = ?",
            (reference, organisation_id)
        ):
            flash('That payment reference is already recorded.', 'error')
            return redirect(url_for('students'))

        try:
            db.execute("""
                INSERT INTO users
                (full_name, email, phone, password_hash, role,
                 is_active, must_change_password, created_at, organisation_id)
                VALUES (?, ?, ?, ?, 'student', 0, 0, ?, ?)
            """, (
                full_name,
                email,
                phone,
                generate_password_hash(password),
                now(),
                organisation_id
            ))

            student = row(
                "SELECT id FROM users WHERE lower(email) = lower(?) AND organisation_id = ?",
                (email, organisation_id)
            )
            student_id = student['id']

            db.execute("""
                INSERT INTO student_profiles
                (user_id, class_id, admission_no, guardian_contact, organisation_id)
                VALUES (?, ?, ?, ?, ?)
            """, (
                student_id, class_id, admission_no,
                guardian_contact or None, organisation_id
            ))

            db.execute("""
                INSERT INTO payments
                (student_id, amount, currency, reference, status,
                 verified_by, verified_at, organisation_id)
                VALUES (?, ?, 'UGX', ?, 'Pending', NULL, NULL, ?)
            """, (student_id, amount, reference, organisation_id))

            db.commit()

        except Exception:
            db.rollback()
            raise

        audit(
            current_user()['id'],
            'student_registered',
            'student',
            str(student_id),
            'Student account and pending payment created.'
        )

        flash('Student registered. Account remains inactive until payment approval.', 'success')
        return redirect(url_for('students'))

    @app.post('/students/<int:student_id>/approve')
    @admin_required
    def approve_student(student_id):
        db = get_db()

        student = row(
            "SELECT id FROM users WHERE id = ? AND role = 'student'",
            (student_id,)
        )

        if not student:
            flash('Student account was not found.', 'error')
            return redirect(url_for('students'))

        payment = row("""
            SELECT id, status FROM payments
            WHERE student_id = ?
            ORDER BY id DESC LIMIT 1
        """, (student_id,))

        if not payment or payment['status'] != 'Pending':
            flash('This student has no pending payment to approve.', 'error')
            return redirect(url_for('students'))

        db.execute("""
            UPDATE payments
            SET status = 'Approved/Paid', verified_by = ?, verified_at = ?
            WHERE id = ? AND status = 'Pending'
        """, (current_user()['id'], now(), payment['id']))

        db.execute("""
            UPDATE users
            SET is_active = 1, must_change_password = 1
            WHERE id = ? AND role = 'student'
        """, (student_id,))

        db.commit()

        audit(
            current_user()['id'],
            'payment_approved',
            'student',
            str(student_id)
        )

        flash('Payment approved. Student can now log in and change the temporary password.', 'success')
        return redirect(url_for('students'))

    @app.post('/students/<int:student_id>/suspend')
    @admin_required
    def suspend_student(student_id):
        db = get_db()
        student = row(
            "SELECT id FROM users WHERE id = ? AND role = 'student'",
            (student_id,)
        )

        if not student:
            flash('Student account was not found.', 'error')
            return redirect(url_for('students'))

        db.execute(
            "UPDATE users SET is_active = 0 WHERE id = ?",
            (student_id,)
        )
        db.commit()

        audit(
            current_user()['id'],
            'account_suspended',
            'student',
            str(student_id)
        )

        flash('Student account suspended.', 'success')
        return redirect(url_for('students'))

    @app.post('/students/bulk-action')
    @admin_required
    def bulk_student_action():
        db = get_db()
        action = (request.form.get('action') or '').strip().lower()
        raw_ids = request.form.getlist('student_ids')

        allowed_actions = {'suspend', 'restore', 'hide', 'show'}
        if action not in allowed_actions:
            flash('Invalid bulk action.', 'error')
            return redirect(url_for('students'))

        if not raw_ids:
            flash('Select at least one student first.', 'error')
            return redirect(url_for('students'))

        try:
            student_ids = list(dict.fromkeys(int(value) for value in raw_ids))
            if any(student_id <= 0 for student_id in student_ids):
                raise ValueError
        except (TypeError, ValueError):
            flash('The student selection contains an invalid ID.', 'error')
            return redirect(url_for('students'))

        # Validate every selected account before changing any account.
        valid_ids = []
        for student_id in student_ids:
            student = row(
                "SELECT id FROM users WHERE id = ? AND role = 'student'",
                (student_id,)
            )
            if not student:
                flash(
                    'No changes were made. One or more selected student accounts were not found.',
                    'error'
                )
                return redirect(url_for('students'))
            valid_ids.append(student_id)

        actor_id = current_user()['id']
        changed_ids = []
        skipped = 0

        try:
            for student_id in valid_ids:
                if action == 'suspend':
                    db.execute(
                        "UPDATE users SET is_active = 0 "
                        "WHERE id = ? AND role = 'student'",
                        (student_id,)
                    )
                    changed_ids.append(student_id)

                elif action == 'restore':
                    payment = row(
                        """
                        SELECT status FROM payments
                        WHERE student_id = ?
                        ORDER BY id DESC LIMIT 1
                        """,
                        (student_id,)
                    )
                    if payment and payment['status'] in ('Approved/Paid', 'Approved'):
                        db.execute(
                            "UPDATE users SET is_active = 1 "
                            "WHERE id = ? AND role = 'student'",
                            (student_id,)
                        )
                        changed_ids.append(student_id)
                    else:
                        skipped += 1

                elif action == 'hide':
                    db.execute(
                        "UPDATE users SET is_hidden = 1 "
                        "WHERE id = ? AND role = 'student'",
                        (student_id,)
                    )
                    changed_ids.append(student_id)

                elif action == 'show':
                    db.execute(
                        "UPDATE users SET is_hidden = 0 "
                        "WHERE id = ? AND role = 'student'",
                        (student_id,)
                    )
                    changed_ids.append(student_id)

            db.commit()

        except Exception:
            db.rollback()
            raise

        audit_actions = {
            'suspend': 'account_suspended',
            'restore': 'account_restored',
            'hide': 'student_hidden',
            'show': 'student_shown'
        }

        for student_id in changed_ids:
            audit(
                actor_id,
                audit_actions[action],
                'student',
                str(student_id),
                'Performed through bulk student management.'
            )

        if action == 'restore' and skipped:
            flash(
                f'{len(changed_ids)} student account(s) restored. '
                f'{skipped} account(s) were not restored because payment is not approved.',
                'success' if changed_ids else 'error'
            )
        elif changed_ids:
            flash(
                f'{len(changed_ids)} student account(s) updated successfully.',
                'success'
            )
        else:
            flash('No student accounts were changed.', 'error')

        return redirect(url_for('students'))

    @app.post('/announcements')
    @staff_required
    def create_announcement():
        db = get_db()

        aid = db.execute(
            """
            INSERT INTO announcements
            (title, body, target_level, target_class_id,
             publish_at, created_by, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            RETURNING id
            """,
            (
                request.form['title'],
                request.form['body'],
                request.form.get('target_level') or None,
                request.form.get('target_class_id') or None,
                now(),
                current_user()['id'],
                now()
            )
        ).fetchone()['id']

        targets = rows(
            "SELECT id FROM users WHERE role='student' AND is_active=1"
        )

        for target in targets:
            db.execute(
                """
                INSERT INTO notifications
                (user_id, announcement_id, message, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (target['id'], aid, request.form['title'], now())
            )

        db.commit()

        audit(
            current_user()['id'],
            'announcement_published',
            'announcement',
            str(aid)
        )

        flash('Announcement published to the in-app notice stream.', 'success')
        return redirect(url_for('dashboard'))
    @app.get('/admin/resource-permissions')
    @admin_required
    def resource_permissions():
        classes = rows("SELECT id, name, level FROM classes ORDER BY id")
        if not classes:
            abort(404)

        try:
            class_id = int(request.args.get('class_id') or classes[0]['id'])
        except (TypeError, ValueError):
            class_id = classes[0]['id']

        selected_class = row(
            "SELECT id, name, level FROM classes WHERE id=?",
            (class_id,)
        )
        if not selected_class:
            class_id = classes[0]['id']
            selected_class = classes[0]

        students = rows(
            """
            SELECT u.id, u.full_name, u.email, u.is_active
            FROM users u
            JOIN student_profiles sp ON sp.user_id = u.id
            WHERE u.role='student' AND sp.class_id=?
            ORDER BY u.full_name
            """,
            (class_id,)
        )

        resources = rows(
            """
            SELECT id, title, subject_id, topic
            FROM resources
            WHERE class_id=? AND archived=0
            ORDER BY title
            """,
            (class_id,)
        )

        active_grants = rows(
            """
            SELECT g.id, g.granted_at, u.full_name AS student_name,
                   r.title AS resource_title
            FROM resource_access_grants g
            JOIN users u ON u.id=g.student_id
            JOIN resources r ON r.id=g.resource_id
            JOIN student_profiles sp ON sp.user_id=u.id
            WHERE sp.class_id=? AND r.class_id=? AND g.revoked_at IS NULL
            ORDER BY g.granted_at DESC, u.full_name
            """,
            (class_id, class_id)
        )

        return render_template(
            'resource_permissions.html',
            classes=classes,
            selected_class=selected_class,
            students=students,
            resources=resources,
            active_grants=active_grants
        )

    @app.post('/admin/resource-permissions/grant')
    @admin_required
    def grant_resource_permissions():
        db = get_db()
        user = current_user()
        actor_id = user['id']
        organisation_id = user['organisation_id']

        try:
            class_id = int(request.form.get('class_id', ''))
            raw_student_ids = request.form.getlist('student_ids')
            raw_resource_ids = request.form.getlist('resource_ids')

            student_ids = list(dict.fromkeys(int(value) for value in raw_student_ids))
            resource_ids = list(dict.fromkeys(int(value) for value in raw_resource_ids))

            if class_id <= 0 or not student_ids or not resource_ids:
                raise ValueError

            if any(value <= 0 for value in student_ids + resource_ids):
                raise ValueError
        except (TypeError, ValueError):
            flash('Select a valid class, at least one student and at least one resource.', 'error')
            return redirect(url_for('resource_permissions'))

        if not row("SELECT id FROM classes WHERE id=? AND organisation_id=?", (class_id, organisation_id)):
            flash('The selected class was not found. No permissions were changed.', 'error')
            return redirect(url_for('resource_permissions'))

        for student_id in student_ids:
            valid_student = row(
                """
                SELECT u.id FROM users u
                JOIN student_profiles sp ON sp.user_id=u.id
                WHERE u.id=? AND u.role='student' AND sp.class_id=?
                  AND u.organisation_id=? AND sp.organisation_id=?
                """,
                (student_id, class_id, organisation_id, organisation_id)
            )
            if not valid_student:
                flash('No permissions were changed. A selected student is not in this class.', 'error')
                return redirect(url_for('resource_permissions', class_id=class_id))

        for resource_id in resource_ids:
            valid_resource = row(
                """
                SELECT id FROM resources
                WHERE id=? AND class_id=? AND archived=0 AND organisation_id=?
                """,
                (resource_id, class_id, organisation_id)
            )
            if not valid_resource:
                flash('No permissions were changed. A selected resource is unavailable or belongs to another class.', 'error')
                return redirect(url_for('resource_permissions', class_id=class_id))

        created = 0
        skipped = 0

        try:
            for student_id in student_ids:
                for resource_id in resource_ids:
                    existing = row(
                        """
                        SELECT id FROM resource_access_grants
                        WHERE student_id=? AND resource_id=? AND revoked_at IS NULL AND organisation_id=?
                        LIMIT 1
                        """,
                        (student_id, resource_id, organisation_id)
                    )

                    if existing:
                        skipped += 1
                        continue

                    stamp = now()
                    db.execute(
                        """
                        INSERT INTO resource_access_grants
                        (student_id, resource_id, granted_by, granted_at, organisation_id)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (student_id, resource_id, actor_id, stamp, organisation_id)
                    )

                    db.execute(
                        """
                        INSERT INTO audit_logs
                        (actor_id, action, target_type, target_id, details, created_at, organisation_id)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            actor_id,
                            'resource_access_granted',
                            'resource',
                            str(resource_id),
                            f'Bulk download access granted to student ID {student_id}',
                            stamp,
                            organisation_id
                        )
                    )
                    created += 1

            db.commit()
        except Exception:
            db.rollback()
            raise

        flash(
            f'Bulk access granted for {created} student-resource combination(s). '
            f'{skipped} existing active permission(s) skipped.',
            'success'
        )
        return redirect(url_for('resource_permissions', class_id=class_id))

    @app.post('/admin/resource-permissions/revoke')
    @admin_required
    def revoke_resource_permissions():
        db = get_db()
        user = current_user()
        actor_id = user['id']
        organisation_id = user['organisation_id']

        try:
            class_id = int(request.form.get('class_id', ''))
            raw_grant_ids = request.form.getlist('grant_ids')
            grant_ids = list(dict.fromkeys(int(value) for value in raw_grant_ids))

            if class_id <= 0 or not grant_ids:
                raise ValueError

            if any(value <= 0 for value in grant_ids):
                raise ValueError
        except (TypeError, ValueError):
            flash('Select a valid class and at least one active permission to revoke.', 'error')
            return redirect(url_for('resource_permissions'))

        if not row("SELECT id FROM classes WHERE id=? AND organisation_id=?", (class_id, organisation_id)):
            flash('The selected class was not found. No permissions were changed.', 'error')
            return redirect(url_for('resource_permissions'))

        for grant_id in grant_ids:
            valid_grant = row(
                """
                SELECT g.id
                FROM resource_access_grants g
                JOIN resources r ON r.id=g.resource_id
                JOIN student_profiles sp ON sp.user_id=g.student_id
                JOIN users u ON u.id=g.student_id
                WHERE g.id=? AND g.revoked_at IS NULL
                  AND r.class_id=? AND sp.class_id=?
                  AND g.organisation_id=? AND r.organisation_id=?
                  AND sp.organisation_id=? AND u.organisation_id=?
                """,
                (grant_id, class_id, class_id, organisation_id, organisation_id, organisation_id, organisation_id)
            )
            if not valid_grant:
                flash('No permissions were revoked. One or more selected permissions are invalid or no longer active.', 'error')
                return redirect(url_for('resource_permissions', class_id=class_id))

        try:
            for grant_id in grant_ids:
                stamp = now()
                db.execute(
                    """
                    UPDATE resource_access_grants
                    SET revoked_by=?, revoked_at=?
                    WHERE id=? AND organisation_id=? AND revoked_at IS NULL
                    """,
                    (actor_id, stamp, grant_id, organisation_id)
                )

                db.execute(
                    """
                    INSERT INTO audit_logs
                    (actor_id, action, target_type, target_id, details, created_at, organisation_id)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        actor_id,
                        'resource_access_revoked',
                        'resource_access_grant',
                        str(grant_id),
                        'Bulk resource download permission revoked',
                        stamp,
                        organisation_id
                    )
                )

            db.commit()
        except Exception:
            db.rollback()
            raise

        flash(f'{len(grant_ids)} bulk permission(s) revoked.', 'success')
        return redirect(url_for('resource_permissions', class_id=class_id))

    @app.route('/library',methods=['GET','POST'])
    @role_required('admin','teacher','student')
    def library():
        u=current_user(); profile=assigned_student() if u['role']=='student' else None
        if request.method=='POST':
            if u['role']=='student':
                rid=int(request.form['resource_id']); assigned_student(class_id=row('SELECT class_id FROM resources WHERE id=?',(rid,))['class_id']); get_db().execute('INSERT INTO download_requests(student_id,resource_id,reason,created_at) VALUES(?,?,?,?)',(u['id'],rid,request.form.get('reason',''),now())); get_db().commit(); audit(u['id'],'download_requested','resource',str(rid)); flash('Download request sent to an administrator.','success')
            else:
                f=request.files.get('file'); ext=(f.filename.rsplit('.',1)[-1].lower() if f and '.' in f.filename else '')
                if not f or ext not in ALLOWED_UPLOADS:
                    flash('Upload a PDF, Word document, PowerPoint presentation, or image file.','error')
                else:
                    token = None
                    if ext == 'pdf':
                        token, error = save_resource_pdf(f)
                        if error:
                            flash(error, 'error')
                    elif ext in {'docx', 'ppt', 'pptx'}:
                        token, error = save_resource_office(f, ext)
                        if error:
                            flash(error, 'error')
                    else:
                        token=secrets.token_hex(8)+'_'+secure_filename(f.filename)
                        f.save(Path(app.config['UPLOAD_DIR'])/token)
                    if token:
                        db=get_db()
                        db.execute('INSERT INTO resources(title,description,filename,level,class_id,subject_id,topic,uploaded_by,created_at) VALUES(?,?,?,?,?,?,?,?,?)',(request.form['title'],request.form.get('description',''),token,request.form['level'],request.form['class_id'],request.form['subject_id'],request.form.get('topic',''),u['id'],now()))
                        db.commit()
                        audit(u['id'],'resource_uploaded','resource',token)
                        flash('Resource uploaded.','success')
        if u['role']=='student':
            resources=rows(
                '''
                SELECT r.*, c.name AS class_name, s.name AS subject_name,
                    CASE WHEN
                        EXISTS (
                            SELECT 1 FROM download_requests dr
                            WHERE dr.student_id=? AND dr.resource_id=r.id
                              AND dr.status='Approved' AND dr.expires_at>=?
                        )
                        OR EXISTS (
                            SELECT 1 FROM resource_access_grants g
                            WHERE g.student_id=? AND g.resource_id=r.id
                              AND g.revoked_at IS NULL
                        )
                    THEN 1 ELSE 0 END AS can_download
                FROM resources r
                JOIN classes c ON c.id=r.class_id
                JOIN subjects s ON s.id=r.subject_id
                WHERE r.class_id=? AND r.archived=0
                ORDER BY r.created_at DESC
                ''',
                (u['id'], now(), u['id'], profile['class_id'])
            )
        else: resources=rows('SELECT r.*,c.name class_name,s.name subject_name,u.full_name uploader FROM resources r JOIN classes c ON c.id=r.class_id JOIN subjects s ON s.id=r.subject_id LEFT JOIN users u ON u.id=r.uploaded_by WHERE r.archived=0 ORDER BY r.created_at DESC')
        return render_template('library.html',resources=resources,profile=profile,requests=rows('SELECT dr.*,u.full_name,r.title FROM download_requests dr JOIN users u ON u.id=dr.student_id JOIN resources r ON r.id=dr.resource_id ORDER BY dr.id DESC') if u['role']=='admin' else [])
    def save_assessment_image(upload, organisation_id, category):
        if not upload or not upload.filename:
            return None, None

        if category not in {'question_references', 'answer_drawings'}:
            return None, 'Invalid assessment image category.'

        original = secure_filename(upload.filename)
        extension = original.rsplit('.', 1)[-1].lower() if '.' in original else ''

        if extension not in {'png', 'jpg', 'jpeg'}:
            return None, 'Choose a PNG, JPG or JPEG image.'

        content = upload.stream.read(25 * 1024 * 1024 + 1)

        if len(content) > 25 * 1024 * 1024:
            return None, 'The image must be 25 MB or smaller.'

        valid = (
            extension == 'png' and content.startswith(bytes.fromhex('89504e470d0a1a0a'))
        ) or (
            extension in {'jpg', 'jpeg'} and content.startswith(bytes.fromhex('ffd8ff'))
        )

        if not valid:
            return None, 'The uploaded image is invalid.'

        if not all(os.getenv(key) for key in (
            'CLOUDINARY_CLOUD_NAME',
            'CLOUDINARY_API_KEY',
            'CLOUDINARY_API_SECRET'
        )):
            return None, 'Private assessment image storage is not configured.'

        public_id = (
            f'hsh_assessments/org_{organisation_id}/{category}/'
            f'{secrets.token_hex(16)}'
        )

        try:
            result = cloudinary.uploader.upload(
                io.BytesIO(content),
                resource_type='image',
                type='authenticated',
                public_id=public_id,
                format=extension,
                overwrite=False
            )
            return 'cld_assessment_' + result.get('public_id', public_id), None
        except Exception:
            app.logger.exception('Private assessment image upload failed')
            return None, 'Could not upload the image. Please try again.'

    def remove_assessment_image(storage_key):
        prefix = 'cld_assessment_'

        if not storage_key or not storage_key.startswith(prefix):
            return

        public_id = storage_key[len(prefix):]

        try:
            cloudinary.uploader.destroy(
                public_id,
                resource_type='image',
                type='authenticated',
                invalidate=True
            )
        except Exception:
            app.logger.exception(
                'Private assessment image cleanup failed'
            )
    def save_resource_pdf(upload):
        if not all(os.getenv(key) for key in (
            'CLOUDINARY_CLOUD_NAME',
            'CLOUDINARY_API_KEY',
            'CLOUDINARY_API_SECRET'
        )):
            return None, 'Cloud PDF storage is not configured.'

        public_id = 'hsh_resources/' + secrets.token_hex(16)
        try:
            result = cloudinary.uploader.upload(
                upload.stream,
                resource_type='image',
                type='authenticated',
                public_id=public_id,
                format='pdf',
                overwrite=False
            )
            return 'cld_pdf_' + result.get('public_id', public_id), None
        except Exception:
            app.logger.exception('Cloudinary resource PDF upload failed')
            return None, 'Could not upload the PDF. Please try again.'

    def save_resource_office(upload, extension):
        if not all(os.getenv(key) for key in (
            'CLOUDINARY_CLOUD_NAME',
            'CLOUDINARY_API_KEY',
            'CLOUDINARY_API_SECRET'
        )):
            return None, 'Cloud Office storage is not configured.'

        extension = extension.lower().lstrip('.')
        if extension not in {'docx', 'ppt', 'pptx'}:
            return None, 'Unsupported Office document format.'

        public_id = f'hsh_resources/{secrets.token_hex(16)}.{extension}'

        try:
            result = cloudinary.uploader.upload(
                upload.stream,
                resource_type='raw',
                type='authenticated',
                public_id=public_id,
                overwrite=False
            )
            return 'cld_raw_' + result.get('public_id', public_id), None
        except Exception:
            app.logger.exception('Cloudinary Office resource upload failed')
            return None, 'Could not upload the Office document. Please try again.'

    def resource_cloudinary_raw_url(resource, attachment=False):
        public_id = resource['filename'][len('cld_raw_'):]
        extension = Path(public_id).suffix.lower().lstrip('.')

        if extension not in {'docx', 'ppt', 'pptx'}:
            abort(404)

        expires_at = int(datetime.now(timezone.utc).timestamp()) + 3600
        return cloudinary.utils.private_download_url(
            public_id,
            extension,
            resource_type='raw',
            type='authenticated',
            expires_at=expires_at,
            attachment=attachment
        )

    def resource_cloudinary_url(resource, attachment=False):
        public_id = resource['filename'][len('cld_pdf_'):]
        expires_at = int(datetime.now(timezone.utc).timestamp()) + 3600
        return cloudinary.utils.private_download_url(
            public_id,
            'pdf',
            resource_type='image',
            type='authenticated',
            expires_at=expires_at,
            attachment=attachment
        )

    def assessment_image_url(storage_key):
        prefix = 'cld_assessment_'
        if not storage_key or not storage_key.startswith(prefix):
            abort(404)

        public_id = storage_key[len(prefix):]
        extension = Path(public_id).suffix.lower().lstrip('.')
        if extension not in {'png', 'jpg', 'jpeg'}:
            abort(404)

        expires_at = int(datetime.now(timezone.utc).timestamp()) + 3600
        return cloudinary.utils.private_download_url(
            public_id,
            extension,
            resource_type='image',
            type='authenticated',
            expires_at=expires_at,
            attachment=False
        )

    def resource_file_details(resource):
        if resource['filename'].startswith('cld_pdf_'):
            title = (resource['title'] or '').strip() or 'Resource'
            if Path(title).suffix.lower() != '.pdf':
                title += '.pdf'
            return None, title, 'application/pdf'

        if resource['filename'].startswith('cld_raw_'):
            public_id = resource['filename'][len('cld_raw_'):]
            extension = Path(public_id).suffix.lower()
            if extension not in {'.docx', '.ppt', '.pptx'}:
                abort(404)
            title = (resource['title'] or '').strip() or Path(public_id).name
            if Path(title).suffix.lower() != extension:
                title += extension
            mimetype = mimetypes.guess_type('resource' + extension)[0] or 'application/octet-stream'
            return None, title, mimetype

        path = Path(app.config['UPLOAD_DIR']) / resource['filename']
        if not path.is_file():
            abort(404)

        extension = path.suffix.lower()
        title = (resource['title'] or '').strip() or path.stem

        if Path(title).suffix.lower() != extension:
            title = f'{title}{extension}'

        mimetype = mimetypes.guess_type(path.name)[0] or 'application/octet-stream'
        return path, title, mimetype

    def cloudinary_office_document_to_pdf(resource):
        _, display_name, _ = resource_file_details(resource)
        extension = Path(resource['filename']).suffix.lower()

        with tempfile.TemporaryDirectory(prefix='hsh-cloud-office-') as temp_dir:
            source_path = Path(temp_dir) / f'original{extension}'
            download_url = resource_cloudinary_raw_url(resource, attachment=False)

            try:
                with urllib.request.urlopen(download_url, timeout=30) as response:
                    content = response.read(25 * 1024 * 1024 + 1)
            except Exception:
                app.logger.exception('Cloudinary Office resource download failed')
                abort(503, description='This Office document could not be retrieved for reading.')

            if len(content) > 25 * 1024 * 1024:
                abort(413, description='This Office document exceeds the supported file size.')

            source_path.write_bytes(content)
            return office_document_to_pdf(source_path)


    def office_document_to_pdf(path):
        try:
            with tempfile.TemporaryDirectory(prefix='hsh-office-') as temp_dir:
                output_dir = Path(temp_dir)
                profile_dir = output_dir / 'lo-profile'

                result = subprocess.run(
                    [
                        'libreoffice',
                        '--headless',
                        f'-env:UserInstallation={profile_dir.as_uri()}',
                        '--convert-to', 'pdf',
                        '--outdir', str(output_dir),
                        str(path)
                    ],
                    capture_output=True,
                    text=True,
                    timeout=90,
                    check=False
                )

                pdf_path = output_dir / f'{path.stem}.pdf'

                if result.returncode != 0 or not pdf_path.is_file() or pdf_path.stat().st_size == 0:
                    abort(503, description='This Office document could not be converted for reading.')

                return io.BytesIO(pdf_path.read_bytes())

        except FileNotFoundError:
            abort(503, description='Office document preview is unavailable because the converter is not installed.')
        except subprocess.TimeoutExpired:
            abort(503, description='Office document conversion took too long. Please try again.')

    @app.get('/resource/<int:resource_id>/reader')
    @role_required('admin','teacher','student')
    def resource_reader(resource_id):
        resource = row(
            "SELECT r.*, c.name AS class_name, s.name AS subject_name "
            "FROM resources r "
            "JOIN classes c ON c.id = r.class_id "
            "JOIN subjects s ON s.id = r.subject_id "
            "WHERE r.id = ? AND r.archived = 0",
            (resource_id,)
        )

        if not resource:
            abort(404)

        if current_user()['role'] == 'student':
            assigned_student(class_id=resource['class_id'])

        _, _, mimetype = resource_file_details(resource)

        if Path(resource['filename']).suffix.lower() in {'.docx', '.ppt', '.pptx'}:
            mimetype = 'application/pdf'

        return render_template(
            'resource_reader.html',
            resource=resource,
            mimetype=mimetype
        )

    @app.get('/resource/<int:resource_id>/view')
    @role_required('admin','teacher','student')
    def view_resource(resource_id):
        r = row('SELECT * FROM resources WHERE id=? AND archived=0', (resource_id,))
        if not r:
            abort(404)
        if current_user()['role'] == 'student':
            assigned_student(class_id=r['class_id'])

        if r['filename'].startswith('cld_pdf_'):
            return redirect(resource_cloudinary_url(r, attachment=False))

        path, display_name, mimetype = resource_file_details(r)

        if r['filename'].startswith('cld_raw_'):
            pdf_file = cloudinary_office_document_to_pdf(r)
            return send_file(
                pdf_file,
                mimetype='application/pdf',
                as_attachment=False,
                download_name=f'{Path(display_name).stem}.pdf'
            )

        if Path(r['filename']).suffix.lower() in {'.docx', '.ppt', '.pptx'}:
            pdf_file = office_document_to_pdf(path)
            return send_file(
                pdf_file,
                mimetype='application/pdf',
                as_attachment=False,
                download_name=f'{Path(display_name).stem}.pdf'
            )

        return send_file(
            path,
            mimetype=mimetype,
            as_attachment=False,
            download_name=display_name,
            conditional=True
        )

    @app.post('/downloads/<int:req_id>/<decision>')
    @admin_required
    def decide_download(req_id,decision):
        if decision not in {'approve','reject'}: abort(400)
        status='Approved' if decision=='approve' else 'Rejected'; expiry=(datetime.now(timezone.utc)+timedelta(days=2)).isoformat() if status=='Approved' else None; db=get_db(); db.execute('UPDATE download_requests SET status=?,decided_by=?,decided_at=?,expires_at=? WHERE id=?',(status,current_user()['id'],now(),expiry,req_id)); db.commit(); audit(current_user()['id'],f'download_{decision}','download_request',str(req_id)); flash(f'Download request {status.lower()}.','success'); return redirect(url_for('library'))

    @app.get('/resource/<int:resource_id>/download')
    @role_required('admin', 'teacher', 'student')
    def download_resource(resource_id):
        user = current_user()
        r = row('SELECT * FROM resources WHERE id=?', (resource_id,))

        if not r:
            abort(404)

        if user['role'] == 'student':
            assigned_student(class_id=r['class_id'])
            individual_approval = row(
                "SELECT id FROM download_requests "
                "WHERE student_id=? AND resource_id=? "
                "AND status='Approved' AND expires_at>=? "
                "ORDER BY id DESC LIMIT 1",
                (user['id'], resource_id, now())
            )

            bulk_grant = row(
                "SELECT id FROM resource_access_grants "
                "WHERE student_id=? AND resource_id=? "
                "AND revoked_at IS NULL LIMIT 1",
                (user['id'], resource_id)
            )

            if not individual_approval and not bulk_grant:
                abort(403)

        if r['filename'].startswith('cld_pdf_'):
            return redirect(resource_cloudinary_url(r, attachment=True))

        if r['filename'].startswith('cld_raw_'):
            return redirect(resource_cloudinary_raw_url(r, attachment=True))

        path, display_name, mimetype = resource_file_details(r)
        return send_file(
            path,
            mimetype=mimetype,
            as_attachment=True,
            download_name=secure_filename(display_name),
            conditional=True
        )

    @app.get('/assessment-image/<kind>/<int:image_id>')
    @role_required('admin', 'teacher', 'student')
    def view_assessment_image(kind, image_id):
        user = current_user()
        organisation_id = user['organisation_id']

        if kind == 'reference':
            image = row(
                """
                SELECT i.storage_key, t.class_id
                FROM question_reference_images i
                JOIN questions q ON q.id = i.question_id
                    AND q.organisation_id = i.organisation_id
                JOIN tests t ON t.id = q.test_id
                    AND t.organisation_id = q.organisation_id
                WHERE i.id = ? AND i.organisation_id = ?
                """,
                (image_id, organisation_id)
            )

        elif kind == 'drawing':
            image = row(
                """
                SELECT i.storage_key, s.student_id, t.class_id
                FROM answer_drawings i
                JOIN answers a ON a.id = i.answer_id
                    AND a.organisation_id = i.organisation_id
                JOIN submissions s ON s.id = a.submission_id
                    AND s.organisation_id = a.organisation_id
                JOIN tests t ON t.id = s.test_id
                    AND t.organisation_id = s.organisation_id
                WHERE i.id = ? AND i.organisation_id = ?
                """,
                (image_id, organisation_id)
            )

        else:
            abort(404)

        if not image:
            abort(404)

        if user['role'] == 'student':
            assigned_student(class_id=image['class_id'])

            if kind == 'drawing' and image['student_id'] != user['id']:
                abort(403)

        return redirect(assessment_image_url(image['storage_key']))

    @app.route('/timetable',methods=['GET','POST'])
    @role_required('admin','teacher','student')
    def timetable():
        u = current_user()
        profile = assigned_student() if u['role'] == 'student' else None

        if request.method == 'POST':
            if u['role'] == 'student':
                abort(403)

            db = get_db()
            meet = request.form['meet_url']

            if not meet.startswith('https://meet.google.com/'):
                flash('Use a valid Google Meet URL.', 'error')
            else:
                lesson_id = db.execute(
                    """
                    INSERT INTO lessons
                    (title, class_id, subject_id, teacher_id,
                     starts_at, ends_at, meet_url, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    RETURNING id
                    """,
                    (
                        request.form['title'],
                        request.form['class_id'],
                        request.form['subject_id'],
                        u['id'],
                        request.form['starts_at'],
                        request.form['ends_at'],
                        meet,
                        now()
                    )
                ).fetchone()['id']

                db.commit()
                audit(u['id'], 'lesson_created', 'lesson', str(lesson_id))
                flash('Lesson scheduled.', 'success')

        if profile:
            lesson_rows = rows(
                """
                SELECT l.*, c.name class_name, s.name subject_name,
                       u.full_name teacher
                FROM lessons l
                JOIN classes c ON c.id = l.class_id
                JOIN subjects s ON s.id = l.subject_id
                LEFT JOIN users u ON u.id = l.teacher_id
                WHERE l.class_id = ?
                ORDER BY l.starts_at
                """,
                (profile['class_id'],)
            )
        else:
            lesson_rows = rows(
                """
                SELECT l.*, c.name class_name, s.name subject_name,
                       u.full_name teacher
                FROM lessons l
                JOIN classes c ON c.id = l.class_id
                JOIN subjects s ON s.id = l.subject_id
                LEFT JOIN users u ON u.id = l.teacher_id
                ORDER BY l.starts_at
                """
            )

        return render_template(
            'timetable.html',
            lessons=lesson_rows,
            profile=profile
        )
    @app.route('/tests',methods=['GET','POST'])
    @role_required('admin','teacher','student')
    def tests():
        u = current_user()
        profile = assigned_student() if u['role'] == 'student' else None
        if request.method == 'POST':
            if u['role'] == 'student':
                abort(403)

            db = get_db()
            organisation_id = u['organisation_id']

            # Never trust class or subject IDs supplied by the browser.
            valid_class = row(
                'SELECT id FROM classes WHERE id=? AND organisation_id=?',
                (request.form['class_id'], organisation_id)
            )
            valid_subject = row(
                'SELECT id FROM subjects WHERE id=? AND organisation_id=?',
                (request.form['subject_id'], organisation_id)
            )

            if not valid_class or not valid_subject:
                flash('Select a valid class and subject.', 'error')
                return redirect(url_for('tests'))

            tid = db.execute(
                """
                INSERT INTO tests
                (title, instructions, class_id, subject_id, topic,
                 opens_at, closes_at, max_marks, created_by, created_at,
                 organisation_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                RETURNING id
                """,
                (
                    request.form['title'],
                    request.form['instructions'],
                    request.form['class_id'],
                    request.form['subject_id'],
                    request.form['topic'],
                    request.form['opens_at'],
                    request.form['closes_at'],
                    request.form['max_marks'],
                    u['id'],
                    now(),
                    organisation_id
                )
            ).fetchone()['id']

            questions = [
                request.form.get('question_1', ''),
                request.form.get('question_2', ''),
                request.form.get('question_3', '')
            ]

            for i, question_text in enumerate(questions, 1):
                if question_text.strip():
                    db.execute(
                        """
                        INSERT INTO questions
                        (test_id, question_number, question_text, marks,
                         answer_type, organisation_id, allow_paper_upload)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            tid,
                            i,
                            question_text,
                            request.form.get(f'marks_{i}', 1),
                            'long',
                            organisation_id,
                            1 if request.form.get(f'allow_paper_upload_{i}') == 'on' else 0
                        )
                    )

            db.commit()
            audit(u['id'], 'test_created', 'test', str(tid))
            flash('Written test created.', 'success')
            return redirect(url_for('tests'))

        ts = rows(
            """
            SELECT t.*, c.name class_name, s.name subject_name
            FROM tests t
            JOIN classes c ON c.id = t.class_id
            JOIN subjects s ON s.id = t.subject_id
            WHERE t.organisation_id=?
            """ + ('AND t.class_id=? ' if profile else '') + 'ORDER BY t.closes_at',
            (u['organisation_id'], profile['class_id']) if profile
            else (u['organisation_id'],)
        )

        return render_template('tests.html', tests=ts, profile=profile)
    @app.route('/test/<int:test_id>',methods=['GET','POST'])
    @student_required
    def take_test(test_id):
        u = current_user()
        organisation_id = u['organisation_id']

        t = row(
            """
            SELECT t.*, c.name class_name, s.name subject_name
            FROM tests t
            JOIN classes c ON c.id = t.class_id
            JOIN subjects s ON s.id = t.subject_id
            WHERE t.id = ? AND t.organisation_id = ?
            """,
            (test_id, organisation_id)
        )

        if not t:
            abort(404)

        assigned_student(class_id=t['class_id'])

        qs = rows(
            """
            SELECT * FROM questions
            WHERE test_id=? AND organisation_id=?
            ORDER BY question_number
            """,
            (test_id, organisation_id)
        )

        db = get_db()
        sub = row(
            """
            SELECT * FROM submissions
            WHERE test_id=? AND student_id=? AND organisation_id=?
            """,
            (test_id, u['id'], organisation_id)
        )

        if request.method == 'POST':
            if sub and sub['status'] == 'Submitted':
                flash('This script is already submitted and locked.', 'error')
            else:
                upload = request.files.get('script_file')
                uploaded_name = None
                upload_error = None
                new_assessment_images = []
                assessment_uploads = []
                for q in qs:
                    if q['allow_paper_upload']:
                        files = request.files.getlist(
                            f"paper_drawings_{q['id']}"
                        )
                        for image_file in files:
                            if image_file and image_file.filename:
                                assessment_uploads.append(
                                    (q, image_file, 'paper')
                                )

                if upload and upload.filename:
                    original_name = secure_filename(upload.filename)
                    extension = (
                        original_name.rsplit('.', 1)[-1].lower()
                        if '.' in original_name else ''
                    )

                    content = upload.read(25 * 1024 * 1024 + 1)

                    if len(content) > 25 * 1024 * 1024:
                        upload_error = 'The script is too large. Maximum size is 25 MB.'
                    elif extension not in ALLOWED_UPLOADS:
                        upload_error = 'Upload a PDF, PNG or JPG/JPEG image.'
                    elif extension == 'pdf' and not content.startswith(b'%PDF-'):
                        upload_error = 'The uploaded PDF file is invalid.'
                    elif extension == 'png' and not content.startswith(bytes.fromhex('89504e470d0a1a0a')):
                        upload_error = 'The uploaded PNG image is invalid.'
                    elif extension in {'jpg', 'jpeg'} and not content.startswith(bytes.fromhex('ffd8ff')):
                        upload_error = 'The uploaded JPG image is invalid.'

                    if not upload_error:
                        uploaded_name = (
                            secrets.token_hex(12) + '_' + original_name
                        )
                        upload_path = Path(app.config['UPLOAD_DIR']) / uploaded_name
                        upload_path.write_bytes(content)

                # Upload each question's images to private Cloudinary storage.
                if not upload_error:
                    for q, image_file, _ in assessment_uploads:
                        storage_key, image_error = save_assessment_image(
                            image_file,
                            organisation_id,
                            'answer_drawings'
                        )

                        if image_error:
                            upload_error = image_error
                            break

                        new_assessment_images.append(
                            (
                                q,
                                storage_key,
                                secure_filename(image_file.filename)
                            )
                        )

                # Clean up Cloudinary uploads if any image fails validation.
                if upload_error:
                    for _, storage_key, _ in new_assessment_images:
                        public_id = storage_key.removeprefix(
                            'cld_assessment_'
                        )
                        try:
                            cloudinary.uploader.destroy(
                                public_id,
                                resource_type='image',
                                type='authenticated'
                            )
                        except Exception:
                            app.logger.exception(
                                'Assessment image cleanup failed'
                            )

                if upload_error:
                    flash(upload_error, 'error')
                else:
                    if not sub:
                        sid = db.execute(
                            """
                            INSERT INTO submissions
                            (test_id, student_id, status, updated_at, organisation_id)
                            VALUES (?, ?, ?, ?, ?)
                            RETURNING id
                            """,
                            (test_id, u['id'], 'Draft', now(), organisation_id)
                        ).fetchone()['id']
                    else:
                        sid = sub['id']

                    for q in qs:
                        db.execute(
                            """
                            INSERT INTO answers
                            (submission_id, question_id, answer_text, uploaded_file, organisation_id)
                            VALUES (?, ?, ?, ?, ?)
                            ON CONFLICT(submission_id, question_id)
                            DO UPDATE SET
                                answer_text=excluded.answer_text,
                                uploaded_file=COALESCE(
                                    excluded.uploaded_file,
                                    answers.uploaded_file
                                )
                            """,
                            (
                                sid,
                                q['id'],
                                request.form.get(f"answer_{q['id']}", ''),
                                uploaded_name,
                                organisation_id
                            )
                        )

                    # Link uploaded images to their corresponding answers.
                    for q, storage_key, original_filename in new_assessment_images:
                        answer = row(
                            """
                            SELECT id FROM answers
                            WHERE submission_id=?
                              AND question_id=?
                              AND organisation_id=?
                            """,
                            (sid, q['id'], organisation_id)
                        )

                        if not answer:
                            raise RuntimeError(
                                'Could not find the answer for an uploaded image.'
                            )

                        next_page = row(
                            """
                            SELECT COALESCE(MAX(page_number), 0) + 1 AS next_page
                            FROM answer_drawings
                            WHERE answer_id=? AND organisation_id=?
                            """,
                            (answer['id'], organisation_id)
                        )['next_page']

                        db.execute(
                            """
                            INSERT INTO answer_drawings
                            (answer_id, organisation_id, storage_key,
                             original_filename, page_number,
                             uploaded_by, created_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                answer['id'],
                                organisation_id,
                                storage_key,
                                original_filename,
                                next_page,
                                u['id'],
                                now()
                            )
                        )

                    status = (
                        'Submitted'
                        if request.form.get('action') == 'submit'
                        else 'Draft'
                    )

                    db.execute(
                        """
                        UPDATE submissions
                        SET status=?, submitted_at=?, updated_at=?
                        WHERE id=? AND organisation_id=?
                        """,
                        (status, now() if status == 'Submitted' else None, now(), sid, organisation_id)
                    )

                    db.commit()
                    audit(
                        current_user()['id'],
                        f'test_{status.lower()}',
                        'submission',
                        str(sid)
                    )

                    flash(
                        'Script submitted and locked.'
                        if status == 'Submitted'
                        else 'Draft saved.',
                        'success'
                    )

                    sub = row('SELECT * FROM submissions WHERE id=? AND organisation_id=?', (sid, organisation_id))

        answers = {
            x['question_id']: x['answer_text']
            for x in rows('SELECT * FROM answers WHERE submission_id=? AND organisation_id=?', (sub['id'], organisation_id))
        } if sub else {}

        script_file = None
        if sub:
            script_row = row(
                '''
                SELECT uploaded_file
                FROM answers
                WHERE submission_id=? AND organisation_id=?
                  AND uploaded_file IS NOT NULL
                LIMIT 1
                ''',
                (sub['id'], organisation_id)
            )
            script_file = script_row['uploaded_file'] if script_row else None

        test_download_ready = False

        release_record = row(
            'SELECT submission_id FROM submission_releases WHERE submission_id=? AND organisation_id=?',
            (sub['id'], organisation_id)
        ) if sub else None

        if sub and sub['status'] == 'Submitted' and release_record:
            guide = row(
                'SELECT id FROM test_marking_guides WHERE test_id=? AND organisation_id=?',
                (test_id, organisation_id)
            )
            marked_count = row(
                'SELECT COUNT(*) AS total FROM marks WHERE submission_id=? AND organisation_id=?',
                (sub['id'], organisation_id)
            )['total']

            test_download_ready = bool(guide) and marked_count == len(qs) and len(qs) > 0

        return render_template(
            'take_test.html',
            test=t,
            questions=qs,
            submission=sub,
            answers=answers,
            script_file=script_file,
            test_download_ready=test_download_ready
        )

    @app.post('/test-submission/<int:submission_id>/download-request')
    @student_required
    def request_test_download(submission_id):
        sub = row(
            'SELECT test_id FROM submissions WHERE id=? AND student_id=? AND organisation_id=?',
            (submission_id, current_user()['id'], current_user()['organisation_id'])
        )
        if not sub:
            abort(404)

        flash('Download requests are no longer required for released marked tests. Use the download button on your test results page.', 'info')
        return redirect(url_for('take_test', test_id=sub['test_id']))

    @app.get('/mark/<int:submission_id>/script')
    @staff_required
    def view_submission_script(submission_id):
        submission = row(
            'SELECT id FROM submissions WHERE id=? AND status=? AND organisation_id=?',
            (submission_id, 'Submitted', current_user()['organisation_id'])
        )
        if not submission:
            abort(404)

        script = row(
            """
            SELECT uploaded_file
            FROM answers
            WHERE submission_id=? AND organisation_id=?
              AND uploaded_file IS NOT NULL
            """,
            (submission_id, current_user()['organisation_id'])
        )

        if not script or not script['uploaded_file']:
            abort(404)

        stored_name = script['uploaded_file']

        if Path(stored_name).name != stored_name:
            abort(404)

        extension = Path(stored_name).suffix.lower()
        mime_types = {
            '.pdf': 'application/pdf',
            '.png': 'image/png',
            '.jpg': 'image/jpeg',
            '.jpeg': 'image/jpeg'
        }

        if extension not in mime_types:
            abort(404)

        upload_root = Path(app.config['UPLOAD_DIR']).resolve()
        file_path = (upload_root / stored_name).resolve()

        if file_path.parent != upload_root or not file_path.is_file():
            abort(404)

        return send_file(
            str(file_path),
            mimetype=mime_types[extension],
            as_attachment=False,
            conditional=True
        )

    @app.get('/marking')
    @staff_required
    def marking():
        organisation_id = current_user()['organisation_id']
        submissions = rows(
            """
            SELECT s.*, t.title test_title, u.full_name student,
                   c.name class_name
            FROM submissions s
            JOIN tests t
                ON t.id = s.test_id AND t.organisation_id = s.organisation_id
            JOIN users u
                ON u.id = s.student_id AND u.organisation_id = s.organisation_id
            JOIN student_profiles sp
                ON sp.user_id = u.id AND sp.organisation_id = s.organisation_id
            JOIN classes c
                ON c.id = sp.class_id AND c.organisation_id = s.organisation_id
            WHERE s.status = 'Submitted' AND s.organisation_id = ?
            ORDER BY s.submitted_at
            """,
            (organisation_id,)
        )
        return render_template('marking.html', submissions=submissions)
    @app.route('/mark/<int:submission_id>',methods=['GET','POST'])
    @staff_required
    def mark(submission_id):
        sub = row(
            """
            SELECT s.*, t.title test_title, t.max_marks, u.full_name student
            FROM submissions s
            JOIN tests t ON t.id = s.test_id AND t.organisation_id = s.organisation_id
            JOIN users u ON u.id = s.student_id AND u.organisation_id = s.organisation_id
            WHERE s.id = ? AND s.organisation_id = ?
            """,
            (submission_id, current_user()['organisation_id'])
        )

        if not sub:
            abort(404)

        qs = rows(
            """
            SELECT
                q.*,
                a.id AS answer_id,
                a.answer_text,
                m.marks_awarded,
                m.teacher_comment
            FROM questions q
            LEFT JOIN answers a
                ON a.question_id = q.id
                AND a.submission_id = ?
                AND a.organisation_id = q.organisation_id
            LEFT JOIN marks m
                ON m.question_id = q.id
                AND m.submission_id = ?
                AND m.organisation_id = q.organisation_id
            WHERE q.test_id = ?
              AND q.organisation_id = ?
            ORDER BY q.question_number
            """,
            (
                submission_id,
                submission_id,
                sub['test_id'],
                current_user()['organisation_id']
            )
        )

        # Load all uploaded answer images for this submission.
        answer_images = rows(
            """
            SELECT
                i.id,
                i.answer_id,
                i.storage_key,
                i.original_filename,
                i.page_number
            FROM answer_drawings i
            JOIN answers a
                ON a.id = i.answer_id
                AND a.organisation_id = i.organisation_id
            WHERE a.submission_id = ?
              AND i.organisation_id = ?
            ORDER BY i.answer_id, i.page_number, i.id
            """,
            (
                submission_id,
                current_user()['organisation_id']
            )
        )

        images_by_answer = {}
        for image in answer_images:
            images_by_answer.setdefault(
                image['answer_id'], []
            ).append(image)

        for question in qs:
            question['uploaded_images'] = images_by_answer.get(
                question['answer_id'], []
            )

        script_row = row(
            '''
            SELECT uploaded_file
            FROM answers
            WHERE submission_id=? AND organisation_id=?
              AND uploaded_file IS NOT NULL
            LIMIT 1
            ''',
            (submission_id, current_user()['organisation_id'])
        )
        script_file = script_row['uploaded_file'] if script_row else None
        script_url = (
            url_for('view_submission_script', submission_id=submission_id)
            if script_file else None
        )

        guide = row(
            'SELECT * FROM test_marking_guides WHERE test_id=? AND organisation_id=?',
            (sub['test_id'], current_user()['organisation_id'])
        )

        # Load saved digital annotations for this submission.
        saved_annotations = rows(
            """
            SELECT question_id, page_number, annotations_json
            FROM answer_annotations
            WHERE submission_id = ?
              AND organisation_id = ?
            ORDER BY question_id, page_number
            """,
            (
                submission_id,
                current_user()['organisation_id']
            )
        )

        annotations_by_question = {}
        initial_annotations = {}

        for annotation in saved_annotations:
            try:
                annotation_items = json.loads(
                    annotation['annotations_json'] or '[]'
                )
            except (TypeError, ValueError):
                annotation_items = []

            if not isinstance(annotation_items, list):
                annotation_items = []

            question_id = annotation['question_id']
            page_number = annotation['page_number']

            initial_annotations[
                f"{question_id}:{page_number}"
            ] = annotation_items

            annotations_by_question.setdefault(
                question_id, {}
            )[page_number] = annotation_items

        for question in qs:
            question['saved_annotations'] = annotations_by_question.get(
                question['id'], {}
            )

        if request.method == 'POST':
            db = get_db()

            action = request.form.get('action', 'save')
            if action not in ('save', 'release'):
                abort(400)

            organisation_id = current_user()['organisation_id']
            released_at = now() if action == 'release' else None

            # Validate every mark before writing any marks.
            validated_marks = {}
            for q in qs:
                try:
                    awarded = float(request.form.get(f"mark_{q['id']}", 0))
                except (TypeError, ValueError):
                    flash('Invalid mark entered. No marks were saved.', 'error')
                    return redirect(url_for('mark', submission_id=submission_id))
                if awarded < 0 or awarded > float(q['marks']):
                    flash('A mark is outside the allowed question marks.', 'error')
                    return redirect(url_for('mark', submission_id=submission_id))
                validated_marks[q['id']] = awarded

            # Validate digital annotations before any database writes.
            raw_annotations = request.form.get('annotations_payload', '{}')

            if len(raw_annotations) > 2_000_000:
                flash('Annotation data is too large. No marks were saved.', 'error')
                return redirect(url_for('mark', submission_id=submission_id))

            try:
                submitted_annotations = json.loads(raw_annotations or '{}')
            except (TypeError, ValueError):
                submitted_annotations = None

            if not isinstance(submitted_annotations, dict) or len(submitted_annotations) > 500:
                flash('Invalid annotation data. No marks were saved.', 'error')
                return redirect(url_for('mark', submission_id=submission_id))

            valid_question_pages = {}
            for image in answer_images:
                valid_question_pages.setdefault(image['answer_id'], set())

            # Resolve the actual question ID for each uploaded answer image.
            for image in answer_images:
                answer_question = next(
                    (q['id'] for q in qs if q['answer_id'] == image['answer_id']),
                    None
                )
                if answer_question is not None:
                    valid_question_pages.setdefault(answer_question, set()).add(
                        int(image['page_number'])
                    )

            valid_question_ids = {int(q['id']) for q in qs}
            script_extension = (
                script_file.rsplit('.', 1)[-1].lower()
                if script_file else ''
            )

            validated_annotations = {}
            allowed_annotation_types = {
                'tick', 'cross', 'highlight', 'circle', 'arrow', 'comment'
            }

            for key, annotation_list in submitted_annotations.items():
                try:
                    question_text, page_text = key.split(':', 1)
                    question_id = int(question_text)
                    page_number = int(page_text)
                except (AttributeError, TypeError, ValueError):
                    flash('Invalid annotation page. No marks were saved.', 'error')
                    return redirect(url_for('mark', submission_id=submission_id))

                if page_number < 1:
                    flash('Invalid annotation page. No marks were saved.', 'error')
                    return redirect(url_for('mark', submission_id=submission_id))

                if question_id == 0:
                    valid_script_page = (
                        script_extension == 'pdf' and page_number <= 1000
                    ) or (
                        script_extension in {'png', 'jpg', 'jpeg'} and page_number == 1
                    )
                    if not valid_script_page:
                        flash('Annotation does not match the uploaded script.', 'error')
                        return redirect(url_for('mark', submission_id=submission_id))
                elif (
                    question_id not in valid_question_ids
                    or page_number not in valid_question_pages.get(question_id, set())
                ):
                    flash('Annotation does not match an uploaded answer image.', 'error')
                    return redirect(url_for('mark', submission_id=submission_id))

                if not isinstance(annotation_list, list) or len(annotation_list) > 500:
                    flash('Invalid annotations on a page. No marks were saved.', 'error')
                    return redirect(url_for('mark', submission_id=submission_id))

                for annotation in annotation_list:
                    if not isinstance(annotation, dict):
                        flash('Invalid annotation. No marks were saved.', 'error')
                        return redirect(url_for('mark', submission_id=submission_id))

                    if annotation.get('type') not in allowed_annotation_types:
                        flash('Unsupported annotation type. No marks were saved.', 'error')
                        return redirect(url_for('mark', submission_id=submission_id))

                    for coordinate in ('x', 'y', 'x2', 'y2'):
                        value = annotation.get(coordinate)
                        if (
                            isinstance(value, bool)
                            or not isinstance(value, (int, float))
                            or not 0 <= value <= 1
                        ):
                            flash('Invalid annotation coordinates. No marks were saved.', 'error')
                            return redirect(url_for('mark', submission_id=submission_id))

                    if annotation['type'] == 'comment':
                        comment_text = annotation.get('text')
                        if not isinstance(comment_text, str) or not comment_text.strip() or len(comment_text) > 500:
                            flash('Invalid annotation comment. No marks were saved.', 'error')
                            return redirect(url_for('mark', submission_id=submission_id))

                validated_annotations[f'{question_id}:{page_number}'] = annotation_list

            uploaded_guide = request.files.get('marking_guide')

            if uploaded_guide and uploaded_guide.filename:
                original_name = secure_filename(uploaded_guide.filename)

                if not original_name or not original_name.lower().endswith('.pdf'):
                    flash('The marking guide must be a PDF file. Marks were not changed.', 'error')
                    return render_template(
                        'mark.html', submission=sub, questions=qs, guide=guide,
                        script_file=script_file, script_url=script_url, initial_annotations=initial_annotations
                    )

                signature = uploaded_guide.read(5)
                uploaded_guide.seek(0)

                if signature != b'%PDF-':
                    flash('The uploaded file is not a valid PDF. Marks were not changed.', 'error')
                    return render_template(
                        'mark.html', submission=sub, questions=qs, guide=guide,
                        script_file=script_file, script_url=script_url, initial_annotations=initial_annotations
                    )

                stored_name = secrets.token_hex(8) + '_' + original_name
                guide_path = Path(app.config['UPLOAD_DIR']) / stored_name
                uploaded_guide.save(str(guide_path))

                db = get_db()
                db.execute(
                    """
                    INSERT INTO test_marking_guides
                    (test_id, filename, original_name, uploaded_by, uploaded_at, organisation_id)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(test_id)
                    DO UPDATE SET
                        filename=excluded.filename,
                        original_name=excluded.original_name,
                        uploaded_by=excluded.uploaded_by,
                        uploaded_at=excluded.uploaded_at
                    """,
                    (
                        sub['test_id'],
                        stored_name,
                        original_name,
                        current_user()['id'],
                        now(),
                        current_user()['organisation_id']
                    )
                )
            for q in qs:
                awarded = validated_marks[q['id']]
                db.execute(
                    """
                    INSERT INTO marks
                    (submission_id, question_id, marks_awarded,
                     teacher_comment, marked_by, released_at, organisation_id)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(submission_id, question_id)
                    DO UPDATE SET
                        marks_awarded=excluded.marks_awarded,
                        teacher_comment=excluded.teacher_comment,
                        marked_by=excluded.marked_by,
                        released_at=excluded.released_at,
                        organisation_id=excluded.organisation_id
                    """,
                    (
                        submission_id, q['id'], awarded,
                        request.form.get(f"comment_{q['id']}", ''),
                        current_user()['id'], released_at, organisation_id
                    )
                )

            # Save validated digital annotations separately from original work.
            for annotation_key, annotation_items in validated_annotations.items():
                question_text, page_text = annotation_key.split(':', 1)

                db.execute(
                    """
                    INSERT INTO answer_annotations
                        (submission_id, question_id, page_number,
                         annotations_json, updated_by, updated_at, organisation_id)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(submission_id, question_id, page_number)
                    DO UPDATE SET
                        annotations_json=excluded.annotations_json,
                        updated_by=excluded.updated_by,
                        updated_at=excluded.updated_at,
                        organisation_id=excluded.organisation_id
                    """,
                    (
                        submission_id,
                        int(question_text),
                        int(page_text),
                        json.dumps(annotation_items, separators=(',', ':')),
                        current_user()['id'],
                        now(),
                        organisation_id
                    )
                )

            if action == 'release':
                db.execute(
                    """
                    INSERT INTO submission_releases
                        (submission_id, released_by, released_at, organisation_id)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(submission_id) DO UPDATE SET
                        released_by=excluded.released_by,
                        released_at=excluded.released_at,
                        organisation_id=excluded.organisation_id
                    """,
                    (submission_id, current_user()['id'], now(), organisation_id)
                )
                event = 'marks_released'
                message = 'Marks saved and this student’s results released.'
            else:
                db.execute(
                    """
                    DELETE FROM submission_releases
                    WHERE submission_id=? AND organisation_id=?
                    """,
                    (submission_id, organisation_id)
                )
                event = 'marks_saved'
                message = 'Marks saved without releasing this student’s results.'

            db.commit()
            audit(current_user()['id'], event, 'submission', str(submission_id))
            flash(message, 'success')
            return redirect(url_for('marking'))

        return render_template(
            'mark.html', submission=sub, questions=qs, guide=guide,
            script_file=script_file, script_url=script_url, initial_annotations=initial_annotations
        )
    @app.route('/videos',methods=['GET','POST'])
    @role_required('admin','teacher','student')
    def videos():
        u = current_user()
        profile = assigned_student() if u['role'] == 'student' else None

        if request.method == 'POST':
            if u['role'] == 'student':
                abort(403)

            url = request.form['youtube_url']

            if not re.match(r'https://(www\.)?youtube\.com/watch\?v=|https://youtu\.be/', url):
                flash('Use an official YouTube watch or youtu.be URL.', 'error')
            else:
                db = get_db()

                video_id = db.execute(
                    """
                    INSERT INTO videos
                    (title, description, youtube_url, class_id,
                     subject_id, topic, created_by, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    RETURNING id
                    """,
                    (
                        request.form['title'],
                        request.form.get('description', ''),
                        url,
                        request.form['class_id'],
                        request.form['subject_id'],
                        request.form['topic'],
                        u['id'],
                        now()
                    )
                ).fetchone()['id']

                db.commit()
                audit(u['id'], 'video_added', 'video', str(video_id))
                flash('YouTube lesson added.', 'success')
                return redirect(url_for('videos'))

        if profile:
            vs = rows(
                """
                SELECT v.*, c.name class_name, s.name subject_name
                FROM videos v
                JOIN classes c ON c.id = v.class_id
                JOIN subjects s ON s.id = v.subject_id
                WHERE v.class_id = ?
                ORDER BY v.id DESC
                """,
                (profile['class_id'],)
            )
        else:
            vs = rows(
                """
                SELECT v.*, c.name class_name, s.name subject_name
                FROM videos v
                JOIN classes c ON c.id = v.class_id
                JOIN subjects s ON s.id = v.subject_id
                ORDER BY v.id DESC
                """
            )

        return render_template('videos.html', videos=vs)

    def staff_photo_folder():
        folder = Path(app.config['UPLOAD_DIR']) / 'staff'
        folder.mkdir(parents=True, exist_ok=True)
        return folder

    def save_staff_photo(upload):
        if not upload or not upload.filename:
            return None, None


        original = secure_filename(upload.filename)
        if '.' not in original:
            return None, 'Choose a PNG, JPG, JPEG or WEBP image.'

        extension = original.rsplit('.', 1)[-1].lower()
        if extension not in {'png', 'jpg', 'jpeg', 'webp'}:
            return None, 'Staff photos must be PNG, JPG, JPEG or WEBP files.'

        upload.stream.seek(0, 2)
        size = upload.stream.tell()
        upload.stream.seek(0)

        if size > 5 * 1024 * 1024:
            return None, 'The staff photo must be 5 MB or smaller.'

        if not all(os.getenv(key) for key in (
            'CLOUDINARY_CLOUD_NAME',
            'CLOUDINARY_API_KEY',
            'CLOUDINARY_API_SECRET'
        )):
            return None, 'Cloud photo storage is not configured.'

        public_id = 'hsh_staff_' + secrets.token_hex(12)

        try:
            cloudinary.uploader.upload(
                upload.stream,
                resource_type='image',
                public_id=public_id,
                overwrite=False
            )
            return 'cld_' + public_id, None
        except Exception:
            app.logger.exception('Cloudinary staff photo upload failed')
            return None, 'Could not upload the staff photo. Please try again.'

    def remove_staff_photo(filename):
        if not filename:
            return

        if filename.startswith('cld_'):
            public_id = filename[4:]
            try:
                cloudinary.uploader.destroy(
                    public_id,
                    resource_type='image',
                    invalidate=True
                )
            except Exception:
                app.logger.exception('Cloudinary staff photo deletion failed')
            return

        safe_name = secure_filename(filename)
        if safe_name == filename:
            folder = staff_photo_folder().resolve()
            photo_path = (folder / safe_name).resolve()
            if photo_path.parent == folder and photo_path.is_file():
                photo_path.unlink()

    @app.get('/about')
    def about():
        profiles = rows("""
            SELECT * FROM staff_profiles
            WHERE is_published = 1
            ORDER BY display_order, full_name
        """)
        return render_template('about.html', profiles=profiles)

    @app.get('/staff-photo/<filename>')
    def staff_photo(filename):
        if filename.startswith('cld_'):
            public_id = filename[4:]
            if not re.fullmatch(r'hsh_staff_[a-f0-9]{24}', public_id):
                abort(404)
            photo_url = cloudinary.utils.cloudinary_url(
                public_id, secure=True, resource_type='image'
            )[0]
            return redirect(photo_url)

        safe_name = secure_filename(filename)
        if not safe_name or safe_name != filename:
            abort(404)
        folder = staff_photo_folder().resolve()
        photo_path = (folder / safe_name).resolve()
        if photo_path.parent != folder or not photo_path.is_file():
            abort(404)
        content_type = mimetypes.guess_type(str(photo_path))[0] or 'application/octet-stream'
        return send_file(photo_path, mimetype=content_type, conditional=True)

    @app.get('/admin/staff')
    @admin_required
    def manage_staff():
        profiles = rows("""
            SELECT * FROM staff_profiles
            ORDER BY display_order, full_name
        """)
        return render_template('manage_staff.html', profiles=profiles)

    @app.route('/admin/staff/new', methods=['GET', 'POST'])
    @admin_required
    def add_staff():
        if request.method == 'POST':
            full_name = request.form.get('full_name', '').strip()
            if not full_name or len(full_name) > 120:
                flash('Enter a staff member name (maximum 120 characters).', 'error')
                return redirect(url_for('add_staff'))

            photo_filename, photo_error = save_staff_photo(request.files.get('photo'))
            if photo_error:
                flash(photo_error, 'error')
                return redirect(url_for('add_staff'))

            try:
                display_order = int(request.form.get('display_order') or 0)
            except ValueError:
                display_order = 0

            timestamp = now()
            db = get_db()
            db.execute("""
                INSERT INTO staff_profiles
                (full_name, job_title, qualifications, institution, experience, bio,
                 email, phone, whatsapp, photo_filename, display_order,
                 is_published, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                full_name,
                request.form.get('job_title', '').strip()[:120],
                request.form.get('qualifications', '').strip()[:1000],
                request.form.get('institution', '').strip()[:180],
                request.form.get('experience', '').strip()[:2000],
                request.form.get('bio', '').strip()[:3000],
                request.form.get('email', '').strip()[:180],
                request.form.get('phone', '').strip()[:40],
                request.form.get('whatsapp', '').strip()[:40],
                photo_filename or '',
                display_order,
                1 if request.form.get('is_published') == 'on' else 0,
                timestamp,
                timestamp
            ))
            db.commit()
            audit(current_user()['id'], 'create', 'staff_profile', '', full_name)
            flash('Staff profile added successfully.', 'success')
            return redirect(url_for('manage_staff'))

        return render_template('staff_form.html', profile=None, page_heading='Add staff member')

    @app.route('/admin/staff/<int:profile_id>/edit', methods=['GET', 'POST'])
    @admin_required
    def edit_staff(profile_id):
        profile = row('SELECT * FROM staff_profiles WHERE id = ?', (profile_id,))
        if not profile:
            abort(404)

        if request.method == 'POST':
            full_name = request.form.get('full_name', '').strip()
            if not full_name or len(full_name) > 120:
                flash('Enter a staff member name (maximum 120 characters).', 'error')
                return redirect(url_for('edit_staff', profile_id=profile_id))

            photo_filename = profile['photo_filename'] or ''
            new_photo, photo_error = save_staff_photo(request.files.get('photo'))
            if photo_error:
                flash(photo_error, 'error')
                return redirect(url_for('edit_staff', profile_id=profile_id))
            if new_photo:
                photo_filename = new_photo

            try:
                display_order = int(request.form.get('display_order') or 0)
            except ValueError:
                display_order = 0

            db = get_db()
            db.execute("""
                UPDATE staff_profiles SET
                    full_name = ?, job_title = ?, qualifications = ?, institution = ?,
                    experience = ?, bio = ?, email = ?, phone = ?, whatsapp = ?,
                    photo_filename = ?, display_order = ?, is_published = ?, updated_at = ?
                WHERE id = ?
            """, (
                full_name,
                request.form.get('job_title', '').strip()[:120],
                request.form.get('qualifications', '').strip()[:1000],
                request.form.get('institution', '').strip()[:180],
                request.form.get('experience', '').strip()[:2000],
                request.form.get('bio', '').strip()[:3000],
                request.form.get('email', '').strip()[:180],
                request.form.get('phone', '').strip()[:40],
                request.form.get('whatsapp', '').strip()[:40],
                photo_filename,
                display_order,
                1 if request.form.get('is_published') == 'on' else 0,
                now(),
                profile_id
            ))
            db.commit()
            if new_photo and profile['photo_filename']:
                remove_staff_photo(profile['photo_filename'])
            audit(current_user()['id'], 'update', 'staff_profile', str(profile_id), full_name)
            flash('Staff profile updated successfully.', 'success')
            return redirect(url_for('manage_staff'))

        return render_template('staff_form.html', profile=profile, page_heading='Edit staff member')

    @app.post('/admin/staff/<int:profile_id>/delete')
    @admin_required
    def delete_staff(profile_id):
        profile = row('SELECT * FROM staff_profiles WHERE id = ?', (profile_id,))
        if not profile:
            abort(404)
        db = get_db()
        db.execute('DELETE FROM staff_profiles WHERE id = ?', (profile_id,))
        db.commit()
        remove_staff_photo(profile['photo_filename'])
        audit(current_user()['id'], 'delete', 'staff_profile', str(profile_id), profile['full_name'])
        flash('Staff profile deleted.', 'success')
        return redirect(url_for('manage_staff'))


    @app.get('/released-results/<int:submission_id>')
    @student_required
    def student_released_result(submission_id):
        user = current_user()
        organisation_id = user['organisation_id']

        sub = row(
            """
            SELECT s.*, t.title AS test_title, t.max_marks,
                   u.full_name AS student, su.name AS subject_name,
                   sr.released_at
            FROM submissions s
            JOIN tests t
              ON t.id = s.test_id AND t.organisation_id = s.organisation_id
            JOIN users u
              ON u.id = s.student_id AND u.organisation_id = s.organisation_id
            JOIN subjects su
              ON su.id = t.subject_id AND su.organisation_id = t.organisation_id
            JOIN submission_releases sr
              ON sr.submission_id = s.id
             AND sr.organisation_id = s.organisation_id
            WHERE s.id = ? AND s.student_id = ?
              AND s.organisation_id = ? AND s.status = 'Submitted'
            """,
            (submission_id, user['id'], organisation_id)
        )

        if not sub:
            abort(403)

        qs = rows(
            """
            SELECT q.*, a.id AS answer_id, a.answer_text,
                   m.marks_awarded, m.teacher_comment
            FROM questions q
            LEFT JOIN answers a
              ON a.question_id = q.id
             AND a.submission_id = ?
             AND a.organisation_id = q.organisation_id
            LEFT JOIN marks m
              ON m.question_id = q.id
             AND m.submission_id = ?
             AND m.organisation_id = q.organisation_id
            WHERE q.test_id = ? AND q.organisation_id = ?
            ORDER BY q.question_number
            """,
            (submission_id, submission_id, sub['test_id'], organisation_id)
        )

        if not qs or any(q['marks_awarded'] is None for q in qs):
            abort(403)

        answer_images = rows(
            """
            SELECT i.id, i.answer_id, i.original_filename, i.page_number
            FROM answer_drawings i
            JOIN answers a
              ON a.id = i.answer_id AND a.organisation_id = i.organisation_id
            WHERE a.submission_id = ? AND i.organisation_id = ?
            ORDER BY i.answer_id, i.page_number, i.id
            """,
            (submission_id, organisation_id)
        )

        images_by_answer = {}
        for image in answer_images:
            images_by_answer.setdefault(image['answer_id'], []).append(image)

        for question in qs:
            question['uploaded_images'] = images_by_answer.get(
                question['answer_id'], []
            )

        script_row = row(
            """
            SELECT uploaded_file FROM answers
            WHERE submission_id = ? AND organisation_id = ?
              AND uploaded_file IS NOT NULL
            LIMIT 1
            """,
            (submission_id, organisation_id)
        )
        script_file = script_row['uploaded_file'] if script_row else None
        script_url = (
            url_for('view_released_result_script', submission_id=submission_id)
            if script_file else None
        )

        guide = row(
            """
            SELECT * FROM test_marking_guides
            WHERE test_id = ? AND organisation_id = ?
            """,
            (sub['test_id'], organisation_id)
        )

        saved_annotations = rows(
            """
            SELECT question_id, page_number, annotations_json
            FROM answer_annotations
            WHERE submission_id = ? AND organisation_id = ?
            ORDER BY question_id, page_number
            """,
            (submission_id, organisation_id)
        )

        initial_annotations = {}
        for annotation in saved_annotations:
            try:
                items = json.loads(annotation['annotations_json'] or '[]')
            except (TypeError, ValueError):
                items = []

            if not isinstance(items, list):
                items = []

            initial_annotations[
                f"{annotation['question_id']}:{annotation['page_number']}"
            ] = items

        total_awarded = sum(float(q['marks_awarded'] or 0) for q in qs)
        total_possible = sum(float(q['marks'] or 0) for q in qs)

        return render_template(
            'student_released_result.html',
            submission=sub,
            questions=qs,
            guide=guide,
            script_file=script_file,
            script_url=script_url,
            initial_annotations=initial_annotations,
            total_awarded=total_awarded,
            total_possible=total_possible
        )

    @app.get('/released-results/<int:submission_id>/image/<int:image_id>')
    @student_required
    def view_released_result_image(submission_id, image_id):
        user = current_user()

        image = row(
            """
            SELECT i.storage_key
            FROM answer_drawings i
            JOIN answers a
              ON a.id = i.answer_id
             AND a.organisation_id = i.organisation_id
            JOIN submissions s
              ON s.id = a.submission_id
             AND s.organisation_id = a.organisation_id
            JOIN submission_releases sr
              ON sr.submission_id = s.id
             AND sr.organisation_id = s.organisation_id
            WHERE i.id = ? AND s.id = ?
              AND s.student_id = ? AND s.organisation_id = ?
              AND s.status = 'Submitted'
            """,
            (
                image_id,
                submission_id,
                user['id'],
                user['organisation_id']
            )
        )

        if not image:
            abort(403)

        return redirect(assessment_image_url(image['storage_key']))

    @app.get('/released-results/<int:submission_id>/script')
    @student_required
    def view_released_result_script(submission_id):
        user = current_user()
        organisation_id = user['organisation_id']

        released = row(
            """
            SELECT s.id
            FROM submissions s
            JOIN submission_releases sr
              ON sr.submission_id = s.id
             AND sr.organisation_id = s.organisation_id
            WHERE s.id = ? AND s.student_id = ?
              AND s.organisation_id = ? AND s.status = 'Submitted'
            """,
            (submission_id, user['id'], organisation_id)
        )
        if not released:
            abort(403)

        script = row(
            """
            SELECT uploaded_file FROM answers
            WHERE submission_id = ? AND organisation_id = ?
              AND uploaded_file IS NOT NULL
            LIMIT 1
            """,
            (submission_id, organisation_id)
        )
        if not script or not script['uploaded_file']:
            abort(404)

        stored_name = script['uploaded_file']
        if Path(stored_name).name != stored_name:
            abort(404)

        mime_types = {
            '.pdf': 'application/pdf',
            '.png': 'image/png',
            '.jpg': 'image/jpeg',
            '.jpeg': 'image/jpeg'
        }
        extension = Path(stored_name).suffix.lower()
        if extension not in mime_types:
            abort(404)

        upload_root = Path(app.config['UPLOAD_DIR']).resolve()
        try:
            file_path = (upload_root / stored_name).resolve(strict=True)
        except (OSError, RuntimeError):
            abort(404)

        if file_path.parent != upload_root or not file_path.is_file():
            abort(404)

        return send_file(
            str(file_path),
            mimetype=mime_types[extension],
            as_attachment=False,
            conditional=True
        )

    @app.get('/released-results/<int:submission_id>/guide')
    @student_required
    def view_released_result_guide(submission_id):
        user = current_user()
        organisation_id = user['organisation_id']

        guide = row(
            """
            SELECT g.filename
            FROM test_marking_guides g
            JOIN tests t
              ON t.id = g.test_id
             AND t.organisation_id = g.organisation_id
            JOIN submissions s
              ON s.test_id = t.id
             AND s.organisation_id = t.organisation_id
            JOIN submission_releases sr
              ON sr.submission_id = s.id
             AND sr.organisation_id = s.organisation_id
            WHERE s.id = ? AND s.student_id = ?
              AND s.organisation_id = ? AND s.status = 'Submitted'
            """,
            (submission_id, user['id'], organisation_id)
        )

        if not guide or not guide['filename']:
            abort(404)

        stored_name = guide['filename']
        if Path(stored_name).name != stored_name:
            abort(404)

        upload_root = Path(app.config['UPLOAD_DIR']).resolve()
        try:
            file_path = (upload_root / stored_name).resolve(strict=True)
        except (OSError, RuntimeError):
            abort(404)

        if file_path.parent != upload_root or not file_path.is_file():
            abort(404)

        return send_file(
            str(file_path),
            mimetype='application/pdf',
            as_attachment=False,
            conditional=True
        )

    @app.get('/test-submission/<int:submission_id>/download')
    @role_required('admin', 'teacher', 'student')
    def download_marked_test(submission_id):
        user = current_user()

        sub = row(
            """
            SELECT s.*, t.title AS test_title,
                   t.results_released, u.full_name AS student
            FROM submissions s
            JOIN tests t ON t.id = s.test_id
                AND t.organisation_id = s.organisation_id
            JOIN users u ON u.id = s.student_id
                AND u.organisation_id = s.organisation_id
            WHERE s.id = ? AND s.organisation_id = ?
            """,
            (submission_id, user['organisation_id'])
        )

        if not sub:
            abort(404)

        if sub['status'] != 'Submitted':
            abort(403)

        # Students may only download their own individually released submission.
        if user['role'] == 'student':
            if sub['student_id'] != user['id']:
                abort(403)

            release_record = row(
                'SELECT submission_id FROM submission_releases WHERE submission_id=? AND organisation_id=?',
                (submission_id, user['organisation_id'])
            )
            if not release_record:
                abort(403)

        # Confirm that every question has a saved mark.
        qs = rows(
            """
            SELECT q.id AS question_id,
                   q.question_number, q.question_text, q.marks,
                   a.id AS answer_id, a.answer_text, a.uploaded_file,
                   m.marks_awarded, m.teacher_comment
            FROM questions q
            LEFT JOIN answers a
                ON a.question_id = q.id
               AND a.submission_id = ?
               AND a.organisation_id = q.organisation_id
            LEFT JOIN marks m
                ON m.question_id = q.id
               AND m.submission_id = ?
               AND m.organisation_id = q.organisation_id
            WHERE q.test_id = ? AND q.organisation_id = ?
            ORDER BY q.question_number
            """,
            (submission_id, submission_id, sub['test_id'], user['organisation_id'])
        )

        if not qs or any(q['marks_awarded'] is None for q in qs):
            abort(403)

        guide = row(
            'SELECT * FROM test_marking_guides WHERE test_id = ? AND organisation_id = ?',
            (sub['test_id'], user['organisation_id'])
        )

        if not guide or not guide['filename']:
            abort(403)

        # Prevent path traversal or access outside the uploads directory.
        upload_root = Path(app.config['UPLOAD_DIR']).resolve()
        stored_name = guide['filename']

        if Path(stored_name).name != stored_name:
            abort(404)

        try:
            guide_path = (upload_root / stored_name).resolve(strict=True)
        except (OSError, RuntimeError):
            abort(404)

        if guide_path.parent != upload_root or not guide_path.is_file():
            abort(404)

        # Retrieve this submission's uploaded answer images.
        answer_images = rows(
            """
            SELECT i.id, i.answer_id, i.storage_key,
                   i.original_filename, i.page_number
            FROM answer_drawings i
            JOIN answers a
              ON a.id = i.answer_id
             AND a.organisation_id = i.organisation_id
            WHERE a.submission_id = ? AND i.organisation_id = ?
            ORDER BY i.answer_id, i.page_number, i.id
            """,
            (submission_id, user['organisation_id'])
        )

        # Retrieve the teacher's saved annotations for each question/page.
        saved_annotations = rows(
            """
            SELECT question_id, page_number, annotations_json
            FROM answer_annotations
            WHERE submission_id = ? AND organisation_id = ?
            ORDER BY question_id, page_number
            """,
            (submission_id, user['organisation_id'])
        )

        # Build a printable report. Escape all user-provided content.
        esc = lambda value: html.escape(
            '' if value is None else str(value)
        )

        total_awarded = sum(float(q['marks_awarded'] or 0) for q in qs)
        total_possible = sum(float(q['marks'] or 0) for q in qs)

        question_sections = []

        for q in qs:
            question_sections.append(
                '<section class="question">'
                f'<h3>Question {esc(q["question_number"])}</h3>'
                f'<p>{esc(q["question_text"])}</p>'
                f'<p><b>Maximum marks:</b> {esc(q["marks"])}</p>'
                f'<p><b>Student answer:</b><br>{esc(q["answer_text"]).replace(chr(10), "<br>")}</p>'
                f'<p><b>Marks awarded:</b> {esc(q["marks_awarded"])}</p>'
                f'<p><b>Teacher comments:</b><br>{esc(q["teacher_comment"]).replace(chr(10), "<br>")}</p>'
                '</section>'
            )

        report = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Marked test report</title>
<style>
body {{font-family:Arial,sans-serif;max-width:850px;margin:35px auto;padding:20px;line-height:1.6;color:#222}}
h1,h2 {{color:#9a742e}}
.question {{border:1px solid #ddd;padding:16px;margin:18px 0;page-break-inside:avoid}}
.summary {{background:#f5f2eb;padding:16px;margin:20px 0}}
button {{padding:10px 18px;cursor:pointer}}
@media print {{button {{display:none}} body {{margin:0}}}}
</style>
</head>
<body>
<button onclick="window.print()">Print report</button>
<h1>Holiday Science Hub</h1>
<h2>Marked Test Report</h2>
<div class="summary">
<p><b>Test:</b> {esc(sub['test_title'])}</p>
<p><b>Student:</b> {esc(sub['student'])}</p>
<p><b>Marks awarded:</b> {esc(total_awarded)} / {esc(total_possible)}</p>
</div>
<h2>Questions, submitted answers and marking</h2>
{''.join(question_sections)}
</body>
</html>
"""

        # Create the ZIP in memory; no temporary file is needed.
        zip_buffer = io.BytesIO()

        with zipfile.ZipFile(
            zip_buffer, mode='w', compression=zipfile.ZIP_DEFLATED
        ) as archive:
            archive.writestr('marked_test_report.html', report)
            archive.write(guide_path, arcname='marking_guide.pdf')

            # Include structured student answers and marking data.
            answer_export = [
                {
                    "question_number": q["question_number"],
                    "question": q["question_text"],
                    "answer": q["answer_text"],
                    "maximum_marks": q["marks"],
                    "marks_awarded": q["marks_awarded"],
                    "teacher_comment": q["teacher_comment"],
                }
                for q in qs
            ]
            archive.writestr(
                "student_answers_and_marks.json",
                json.dumps(answer_export, ensure_ascii=False, indent=2)
            )

            # Include the teacher's saved annotations.
            annotation_export = []
            for annotation in saved_annotations:
                try:
                    items = json.loads(annotation["annotations_json"] or "[]")
                except (TypeError, ValueError):
                    items = []

                if not isinstance(items, list):
                    items = []

                question = next(
                    (q for q in qs if q["question_id"] == annotation["question_id"]),
                    None
                )
                annotation_export.append({
                    "question_number": (
                        question["question_number"] if question else None
                    ),
                    "question_id": annotation["question_id"],
                    "page_number": annotation["page_number"],
                    "annotations": items,
                })

            archive.writestr(
                "teacher_annotations.json",
                json.dumps(annotation_export, ensure_ascii=False, indent=2)
            )

            # Include original uploaded answer images from private Cloudinary storage.
            questions_by_answer = {
                q["answer_id"]: q for q in qs if q["answer_id"] is not None
            }

            for image in answer_images:
                question = questions_by_answer.get(image["answer_id"])
                if question is None:
                    continue

                filename = secure_filename(image["original_filename"] or "")
                extension = Path(filename).suffix.lower()
                if extension not in {".png", ".jpg", ".jpeg"}:
                    abort(404)

                signed_url = assessment_image_url(image["storage_key"])

                try:
                    with urllib.request.urlopen(signed_url, timeout=30) as response:
                        image_content = response.read(25 * 1024 * 1024 + 1)
                except Exception:
                    abort(502)

                if len(image_content) > 25 * 1024 * 1024:
                    abort(413)

                archive_path = (
                    f"answer_images/question_{question['question_number']}/"
                    f"page_{image['page_number']}_{image['id']}_{filename}"
                )
                archive.writestr(archive_path, image_content)

            # Include each original handwritten script without altering it.
            for q in qs:
                script_name = q['uploaded_file']
                if not script_name:
                    continue

                if Path(script_name).name != script_name:
                    abort(404)

                extension = Path(script_name).suffix.lower()
                if extension not in {'.pdf', '.png', '.jpg', '.jpeg'}:
                    abort(404)

                try:
                    script_path = (upload_root / script_name).resolve(strict=True)
                except (OSError, RuntimeError):
                    abort(404)

                if script_path.parent != upload_root or not script_path.is_file():
                    abort(404)

                archive.write(
                    script_path,
                    arcname=f"student_script/{script_name}"
                )

        zip_buffer.seek(0)

        audit(
            user['id'],
            'marked_test_downloaded',
            'submission',
            str(submission_id)
        )

        download_name = secure_filename(
            f"{sub['test_title']}_{sub['student']}_marked_test.zip"
        ) or f"marked_test_{submission_id}.zip"

        return send_file(
            zip_buffer,
            mimetype='application/zip',
            as_attachment=True,
            download_name=download_name
        )

    @app.get('/admin/test-download-requests')
    @admin_required
    def test_download_requests():
        requests_list = rows(
            """
            SELECT
                r.*,
                s.test_id,
                t.title AS test_title,
                u.full_name AS student_name,
                u.email AS student_email
            FROM test_download_requests r
            JOIN submissions s ON s.id = r.submission_id
            JOIN tests t ON t.id = s.test_id
            JOIN users u ON u.id = r.student_id
            ORDER BY
                CASE WHEN r.status = 'Pending' THEN 0 ELSE 1 END,
                r.id DESC
            """
        )
        return render_template(
            'test_download_requests.html',
            requests_list=requests_list
        )

    @app.post('/admin/test-download-requests/<int:req_id>/<decision>')
    @admin_required
    def decide_test_download(req_id, decision):
        if decision not in {'approve', 'reject'}:
            abort(400)

        req = row(
            'SELECT * FROM test_download_requests WHERE id=?',
            (req_id,)
        )
        if not req:
            abort(404)

        if req['status'] != 'Pending':
            flash('This request has already been decided.', 'info')
            return redirect(url_for('test_download_requests'))

        status = 'Approved' if decision == 'approve' else 'Rejected'
        expiry = (
            (datetime.now(timezone.utc) + timedelta(days=2)).isoformat()
            if status == 'Approved' else None
        )

        db = get_db()
        db.execute(
            """
            UPDATE test_download_requests
            SET status=?, decided_by=?, decided_at=?, expires_at=?
            WHERE id=? AND status='Pending'
            """,
            (status, current_user()['id'], now(), expiry, req_id)
        )
        db.commit()

        audit(
            current_user()['id'],
            f'test_download_{decision}',
            'test_download_request',
            str(req_id)
        )

        flash(
            'Test download request approved.' if decision == 'approve'
            else 'Test download request rejected.',
            'success'
        )
        return redirect(url_for('test_download_requests'))

    @app.get('/audit')
    @admin_required
    def audit_page():
        organisation_id = current_user()['organisation_id']
        logs = rows(
            """
            SELECT a.*, u.full_name actor
            FROM audit_logs a
            LEFT JOIN users u
                ON u.id = a.actor_id
                AND u.organisation_id = a.organisation_id
            WHERE a.organisation_id = ?
            ORDER BY a.id DESC
            LIMIT 100
            """,
            (organisation_id,)
        )
        return render_template('audit.html', logs=logs)

    @app.get('/export/students.csv')
    @admin_required
    def export_students():
        organisation_id = current_user()['organisation_id']
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(['name', 'email', 'class', 'level', 'payment', 'active'])

        students = rows(
            """
            SELECT u.full_name, u.email, c.name class_name, c.level,
                   p.status, u.is_active
            FROM users u
            LEFT JOIN student_profiles sp
                ON sp.user_id = u.id
                AND sp.organisation_id = u.organisation_id
            LEFT JOIN classes c
                ON c.id = sp.class_id
                AND c.organisation_id = u.organisation_id
            LEFT JOIN payments p
                ON p.student_id = u.id
                AND p.organisation_id = u.organisation_id
            WHERE u.role = 'student'
              AND u.organisation_id = ?
            """,
            (organisation_id,)
        )

        for student in students:
            writer.writerow([
                student['full_name'],
                student['email'],
                student['class_name'],
                student['level'],
                student['status'],
                student['is_active']
            ])

        return app.response_class(
            out.getvalue(),
            mimetype='text/csv',
            headers={'Content-Disposition': 'attachment; filename=students.csv'}
        )
    @app.cli.command("create-platform-admin")
    def create_platform_admin():
        """Create a Platform Super Admin securely."""
        import click

        name = click.prompt("Platform administrator full name").strip()
        email = click.prompt("Platform administrator email").strip().lower()
        password = click.prompt(
            "Password (minimum 14 characters)",
            hide_input=True,
            confirmation_prompt=True
        )

        if not name or not email or "@" not in email:
            raise click.ClickException("A valid name and email address are required.")
        if len(password) < 14:
            raise click.ClickException("Password must contain at least 14 characters.")

        existing = row(
            "SELECT id FROM platform_admins WHERE lower(email) = lower(?)",
            (email,)
        )
        if existing:
            raise click.ClickException("A platform administrator with that email already exists.")

        db = get_db()
        db.execute(
            """
            INSERT INTO platform_admins
                (full_name, email, password_hash, is_active, must_change_password, created_at)
            VALUES (?, ?, ?, 1, 0, CURRENT_TIMESTAMP)
            """,
            (name, email, generate_password_hash(password))
        )
        db.commit()
        click.echo(f"Platform administrator created: {email}")

    return app
