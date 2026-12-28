import json
import os

from flask import Flask, jsonify
from werkzeug.exceptions import HTTPException
from app.config import (
    ConfigurationError,
    DEFAULT_DEV_CORS_ORIGINS,
    DEFAULT_PROD_CORS_ORIGINS,
    get_config_for_env,
    parse_cors_origins,
    resolve_cors_origins_setting,
    resolve_environment,
    validate_cors_origin,
    validate_production_config,
    validate_verification_config,
)
from app.extensions import db, migrate, jwt, cors
from app.routes.health_routes import health_bp
from app.routes.auth_routes import auth_bp
from app.routes.academic_session_routes import academic_session_bp
from app.routes.academic_term_routes import academic_term_bp
from app.routes.academic_class_routes import academic_class_bp
from app.routes.academic_subject_routes import academic_subject_bp
from app.routes.form_teacher_routes import form_teacher_bp
from app.routes.school_routes import school_bp
from app.routes.student_routes import student_bp
from app.routes.subject_teacher_routes import subject_teacher_bp
from app.routes.class_subject_offering_routes import class_subject_offering_bp
from app.routes.result_configuration_routes import result_configuration_bp
from app.routes.student_subject_score_routes import student_subject_score_bp
from app.routes.student_subject_score_history_routes import (
    student_subject_score_history_bp,
)
from app.routes.psychomotor_skill_routes import psychomotor_skill_bp
from app.routes.student_psychomotor_evaluation_routes import student_psychomotor_evaluation_bp
from app.routes.teacher_routes import teacher_bp
from app.routes.result_routes import result_bp
from app.routes.student_placement_routes import student_placement_bp
from app.routes.score_entry_suspension_routes import score_entry_suspension_bp
from app.routes.user_routes import user_bp
from app.routes.scratch_card_routes import scratch_card_bp
from app.routes.public_result_routes import public_result_bp
from app.routes.school_registration_routes import school_registration_bp
from app.routes.school_access_code_routes import school_access_code_bp
from app.routes.report_routes import report_bp
import app.models

def create_app(config_class=None):
    app = Flask(__name__)
    if config_class is None:
        config_class = get_config_for_env()
    app.config.from_object(config_class)

    # Determine and normalize effective environment based solely on DONEDU_ENV
    raw_env = app.config.get("DONEDU_ENV")
    if (raw_env is None or not str(raw_env).strip()) and app.config.get("TESTING") is True:
        effective_env = "testing"
    else:
        effective_env = resolve_environment(raw_env)

    app.config["DONEDU_ENV"] = effective_env
    app.config["DONEC_ENV"] = effective_env

    # Validate verification settings after final effective configuration is loaded
    validate_verification_config(app.config)

    is_prod = (effective_env == "production")

    # Resolve CORS_ORIGINS on app.config if config_class did not explicitly define one
    # or if it was left unset/None
    if isinstance(config_class, type) and "CORS_ORIGINS" not in config_class.__dict__:
        app.config["CORS_ORIGINS"] = resolve_cors_origins_setting(effective_env)
    elif isinstance(config_class, dict) and "CORS_ORIGINS" not in config_class:
        app.config["CORS_ORIGINS"] = resolve_cors_origins_setting(effective_env)
    elif app.config.get("CORS_ORIGINS") is None:
        app.config["CORS_ORIGINS"] = resolve_cors_origins_setting(effective_env)

    # Parse and validate CORS configuration before extension initialization
    raw_cors = app.config.get("CORS_ORIGINS")
    cors_origins = parse_cors_origins(raw_cors)
    if is_prod:
        if not cors_origins:
            raise ConfigurationError("CORS_ORIGINS must be set and non-empty in production.")
        for origin in cors_origins:
            validate_cors_origin(origin, is_production=True)
    else:
        for origin in cors_origins:
            validate_cors_origin(origin, is_production=False)

    # In production, set DEBUG=False and app.debug=False, enforce EXPOSE_ERROR_DETAILS=False, then validate production configuration
    if is_prod:
        app.config["DEBUG"] = False
        app.debug = False
        app.config["EXPOSE_ERROR_DETAILS"] = False
        validate_production_config(app.config)

    db.init_app(app)
    migrate.init_app(app, db)
    jwt.init_app(app)

    cors.init_app(
        app,
        resources={
            r"/api/.*": {
                "origins": cors_origins,
                "methods": ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
                "allow_headers": ["Content-Type", "Authorization", "X-Requested-With", "Accept"],
                "expose_headers": ["Content-Type", "Authorization"],
                "supports_credentials": False,
                "max_age": 86400,
            },
            r"/api": {
                "origins": cors_origins,
                "methods": ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
                "allow_headers": ["Content-Type", "Authorization", "X-Requested-With", "Accept"],
                "expose_headers": ["Content-Type", "Authorization"],
                "supports_credentials": False,
                "max_age": 86400,
            },
        },
    )

    @app.errorhandler(HTTPException)
    def handle_http_exception(e):
        response = e.get_response()
        response.data = json.dumps({"error": e.description or e.name})
        response.content_type = "application/json"
        return response

    @app.errorhandler(Exception)
    def handle_unexpected_exception(e):
        # Always roll back the uncommitted database session to release transactional locks
        # and prevent dirty session reuse. Rollback does not undo external side effects
        # (such as dispatched emails) or previously committed transactions.
        db.session.rollback()

        app.logger.exception("Unhandled server exception: %s", e)

        # Diagnostic policy: exception details are never exposed in production.
        # In non-production environments (development or testing), details are only exposed
        # if explicitly permitted via EXPOSE_ERROR_DETAILS (default False) or if DEBUG is enabled in development.
        # TESTING=True does not independently expose exception details by default.
        effective_env = app.config.get("DONEDU_ENV")
        is_non_production = effective_env in {"development", "testing"}
        permit_diagnostics = is_non_production and (
            bool(app.config.get("EXPOSE_ERROR_DETAILS", False))
            or (effective_env == "development" and bool(app.config.get("DEBUG")))
        )

        if permit_diagnostics:
            response = jsonify({
                "error": "Internal server error.",
                "details": str(e),
                "type": type(e).__name__,
            })
        else:
            response = jsonify({"error": "Internal server error."})

        response.status_code = 500
        return response


    app.register_blueprint(health_bp, url_prefix="/api")
    app.register_blueprint(auth_bp, url_prefix="/api")
    app.register_blueprint(academic_session_bp, url_prefix="/api")
    app.register_blueprint(academic_term_bp, url_prefix="/api")
    app.register_blueprint(academic_class_bp, url_prefix="/api")
    app.register_blueprint(academic_subject_bp, url_prefix="/api")
    app.register_blueprint(form_teacher_bp, url_prefix="/api")
    app.register_blueprint(school_bp, url_prefix="/api")
    app.register_blueprint(student_bp, url_prefix="/api")
    app.register_blueprint(subject_teacher_bp, url_prefix="/api")
    app.register_blueprint(class_subject_offering_bp, url_prefix="/api")
    app.register_blueprint(result_configuration_bp, url_prefix="/api")
    app.register_blueprint(student_subject_score_bp, url_prefix="/api")
    app.register_blueprint(
        student_subject_score_history_bp,
        url_prefix="/api",
    )
    app.register_blueprint(psychomotor_skill_bp, url_prefix="/api")
    app.register_blueprint(student_psychomotor_evaluation_bp, url_prefix="/api")
    app.register_blueprint(teacher_bp, url_prefix="/api")
    app.register_blueprint(result_bp, url_prefix="/api")
    app.register_blueprint(student_placement_bp, url_prefix="/api")
    app.register_blueprint(score_entry_suspension_bp, url_prefix="/api")
    app.register_blueprint(user_bp, url_prefix="/api")
    app.register_blueprint(scratch_card_bp, url_prefix="/api")
    app.register_blueprint(public_result_bp, url_prefix="/api")
    app.register_blueprint(school_registration_bp, url_prefix="/api")
    app.register_blueprint(school_access_code_bp, url_prefix="/api")
    app.register_blueprint(report_bp, url_prefix="/api/reports")
    return app

