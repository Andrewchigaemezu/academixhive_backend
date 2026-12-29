"""
AcademixHive Live Render Database Cleanup Audit Script (STRICTLY READ-ONLY)

Inspects the live Render PostgreSQL database ('donec') and produces a verified
inventory of all Schools, their ownership, and their dependent records so operators
can identify disposable test Schools while ensuring preservation of the global
SUPER_ADMIN account and all platform-level data.

Strict Safety & Privacy Rules:
1. Target Verification (Pre-Initialization):
   - Validates the configured database URL BEFORE calling create_app() or
     initializing Flask/SQLAlchemy extensions, then re-validates runtime config.
   - Host must match external Render PostgreSQL hostname pattern
     dpg-<id>.render.com or dpg-<id>.<region>-postgres.render.com.
   - Refuses execution if host is localhost, loopback, or non-Render host.
   - Database name must be exactly 'donec'.
   - Driver must be postgresql+psycopg.
   - Current Alembic revision must be 'c5d6e7f8a9b0'.
2. Read-Only Enforcement & Session Cleanup:
   - Sets transaction to READ ONLY on PostgreSQL connection and asserts
     SHOW transaction_read_only = 'on' before executing inventory queries.
   - Executes only SELECT / COUNT queries and read-only SQLAlchemy inspection.
   - Absolutely NO INSERT, UPDATE, DELETE, DDL, migration, or seed operations.
   - Always attempts db.session.rollback(), db.session.close(), db.session.remove(),
     and db.engine.dispose() in a finally block, even if earlier cleanup steps fail.
   - Collects and reports any cleanup failures explicitly without swallowing them,
     and prints success only when both the audit and all cleanup steps succeed.
3. Safe Non-PII Default & Zero Secret Leakage:
   - Defaults to redacted non-PII mode (include_pii=False): prints record IDs,
     counts, statuses, booleans, and timestamps WITHOUT printing school addresses,
     phone numbers, school/applicant/owner emails, or global SUPER_ADMIN personal details.
   - Optional '--include-pii' flag may be passed explicitly when authorized.
   - Never queries for display or logs passwords, hashes, tokens, access-code
     secrets, PINs, PIN fingerprints, or credentials in any mode.
4. Verified Financial / Card Inventory Scope:
   - Reports ScratchCard totals, status breakdown (ACTIVE, REVOKED), and usage
     statistics (cards with usage_count > 0 and valid timestamps) plus
     SchoolAccessCodeRedemption counts.
   - Verified across app.models and all migrations up to c5d6e7f8a9b0: separate
     ScratchCardPurchase, ScratchCardRedemption, wallet balance, wallet transaction,
     financial transaction, and financial transaction entry tables do not exist
     (only wallet RBAC permission names were seeded in c4ee2404dda9).
"""

import argparse
import os
import re
import sys
from typing import Any, Dict, List, Optional

# Ensure project root is in sys.path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from sqlalchemy import func, or_, text
from sqlalchemy.engine import make_url

from app import create_app
from app.config import Config
from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.form_teacher_assignment import FormTeacherAssignment
from app.models.permission import Permission
from app.models.psychomotor_skill import PsychomotorSkill
from app.models.result_computation_run import ResultComputationRun
from app.models.result_grading_band import ResultGradingBand
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_access_code import SchoolAccessCode, SchoolAccessCodeRedemption
from app.models.school_class import SchoolClass
from app.models.school_registration_application import SchoolRegistrationApplication
from app.models.school_result_configuration import SchoolResultConfiguration
from app.models.score_entry_suspension import ScoreEntrySuspension
from app.models.scratch_card import ScratchCard
from app.models.student import Student
from app.models.student_enrollment import StudentEnrollment
from app.models.student_psychomotor_evaluation import StudentPsychomotorEvaluation
from app.models.student_subject_result import StudentSubjectResult
from app.models.student_subject_score import StudentSubjectScore
from app.models.student_subject_score_audit import StudentSubjectScoreAudit
from app.models.student_term_placement import StudentTermPlacement
from app.models.student_term_result import StudentTermResult
from app.models.subject import Subject
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.models.user_role import UserRole
from app.models.verification_code import VerificationCode


EXPECTED_ALEMBIC_REVISION = "c5d6e7f8a9b0"
EXPECTED_DB_NAME = "donec"
RENDER_PG_HOST_PATTERN = re.compile(
    r"^dpg-[a-z0-9-]+\.(?:[a-z0-9-]+-postgres\.)?render\.com$"
)


def resolve_configured_database_url() -> str:
    """
    Resolves the configured database URL before create_app() and database
    extension initialization.
    """
    return (
        os.getenv("DATABASE_URL")
        or os.getenv("SQLALCHEMY_DATABASE_URI")
        or getattr(Config, "SQLALCHEMY_DATABASE_URI", None)
        or ""
    )


def verify_database_target(db_uri: str) -> Dict[str, str]:
    """
    Validates that the configured database target is the external Render database
    and NOT localhost or donec_dev.
    """
    if not db_uri:
        raise RuntimeError("SAFETY ABORT: SQLALCHEMY_DATABASE_URI is unset or empty.")

    u = make_url(db_uri)
    host = (u.host or "").lower()
    db_name = u.database or ""
    driver = u.drivername
    sslmode = u.query.get("sslmode", "")

    # Reject localhost or loopbacks immediately
    dev_hosts = {"localhost", "127.0.0.1", "0.0.0.0", "::1"}
    if host in dev_hosts or host.endswith(".local") or host.endswith(".test"):
        raise RuntimeError(
            f"SAFETY ABORT: Resolved host '{host}' points to LOCALHOST / LOCAL ENVIRONMENT. "
            "Refusing to proceed. Connect to Render production before auditing."
        )

    # Validate strict external Render PostgreSQL hostname allow-list pattern.
    # Rejects bare 'dpg-*' without '.render.com' or untrusted domains like 'dpg-foo.evil.com'.
    if not RENDER_PG_HOST_PATTERN.fullmatch(host):
        raise RuntimeError(
            f"SAFETY ABORT: Host '{host}' is not an allowed external Render PostgreSQL host. "
            "Expected hostname matching 'dpg-<id>.<region>-postgres.render.com' or 'dpg-<id>.render.com'."
        )

    # Validate database name
    if db_name != EXPECTED_DB_NAME:
        raise RuntimeError(
            f"SAFETY ABORT: Database name is '{db_name}'. Expected '{EXPECTED_DB_NAME}'."
        )

    # Validate driver
    if driver != "postgresql+psycopg":
        raise RuntimeError(
            f"SAFETY ABORT: Driver is '{driver}'. Expected 'postgresql+psycopg' for Psycopg 3."
        )

    # Validate SSL
    if sslmode.lower() not in ("require", "verify-ca", "verify-full"):
        raise RuntimeError(
            f"SAFETY ABORT: Render external connection requires SSL. Found sslmode='{sslmode}'."
        )

    return {
        "host": host,
        "database": db_name,
        "driver": driver,
        "sslmode": sslmode,
    }


def verify_alembic_revision() -> str:
    """Verifies that the database has been migrated to the expected revision."""
    result = db.session.execute(text("SELECT version_num FROM alembic_version LIMIT 1")).scalar()
    if not result:
        raise RuntimeError("SAFETY ABORT: alembic_version table is empty or missing.")
    if result != EXPECTED_ALEMBIC_REVISION:
        raise RuntimeError(
            f"SAFETY ABORT: Database Alembic revision is '{result}', expected '{EXPECTED_ALEMBIC_REVISION}'."
        )
    return str(result)


def audit_school(school: School, include_pii: bool = False) -> Dict[str, Any]:
    """
    Audits a single school and counts all its dependent records.
    When include_pii is False (default), personal details (addresses, phones,
    school/applicant/owner emails, owner names) are omitted.
    """
    sid = school.id

    # 1. School-scoped users and UserRole links (direct school_id OR user_id)
    school_users = User.query.filter(User.school_id == sid).all()
    school_user_ids = [u.id for u in school_users]
    user_counts_by_role: Dict[str, int] = {}
    user_role_filters = [UserRole.school_id == sid]
    if school_user_ids:
        user_role_filters.append(UserRole.user_id.in_(school_user_ids))
    user_roles = (
        db.session.query(Role.name, func.count(UserRole.id))
        .join(UserRole, UserRole.role_id == Role.id)
        .filter(or_(*user_role_filters))
        .group_by(Role.name)
        .all()
    )
    for role_name, count in user_roles:
        user_counts_by_role[role_name] = count
    user_role_total = sum(user_counts_by_role.values())

    # 2. Academic Sessions & Terms
    session_ids = [s.id for s in AcademicSession.query.filter(AcademicSession.school_id == sid).all()]
    term_ids: List[int] = []
    if session_ids:
        term_objs = AcademicTerm.query.filter(AcademicTerm.academic_session_id.in_(session_ids)).all()
        term_ids = [t.id for t in term_objs]
    term_count = len(term_ids)

    # 3. Classes & Subjects (direct school_id or parent session)
    class_filters = [SchoolClass.school_id == sid]
    if session_ids:
        class_filters.append(SchoolClass.academic_session_id.in_(session_ids))
    class_ids = [c.id for c in SchoolClass.query.filter(or_(*class_filters)).all()]
    subject_ids = [s.id for s in Subject.query.filter(Subject.school_id == sid).all()]

    # 4. Offerings & Teacher Assignments (include direct & indirect FKs)
    offering_ids: List[int] = []
    offering_filters = []
    if class_ids:
        offering_filters.append(ClassSubjectOffering.school_class_id.in_(class_ids))
    if subject_ids:
        offering_filters.append(ClassSubjectOffering.subject_id.in_(subject_ids))
    if term_ids:
        offering_filters.append(ClassSubjectOffering.academic_term_id.in_(term_ids))
    if offering_filters:
        offering_ids = [
            o.id for o in ClassSubjectOffering.query.filter(or_(*offering_filters)).all()
        ]
    offering_count = len(offering_ids)

    subject_teacher_count = 0
    sta_filters = []
    if school_user_ids:
        sta_filters.append(SubjectTeacherAssignment.teacher_id.in_(school_user_ids))
    if class_ids:
        sta_filters.append(SubjectTeacherAssignment.school_class_id.in_(class_ids))
    if subject_ids:
        sta_filters.append(SubjectTeacherAssignment.subject_id.in_(subject_ids))
    if term_ids:
        sta_filters.append(SubjectTeacherAssignment.academic_term_id.in_(term_ids))
    if sta_filters:
        subject_teacher_count = SubjectTeacherAssignment.query.filter(or_(*sta_filters)).count()

    form_teacher_count = 0
    fta_filters = []
    if school_user_ids:
        fta_filters.append(FormTeacherAssignment.teacher_id.in_(school_user_ids))
    if class_ids:
        fta_filters.append(FormTeacherAssignment.school_class_id.in_(class_ids))
    if term_ids:
        fta_filters.append(FormTeacherAssignment.academic_term_id.in_(term_ids))
    if fta_filters:
        form_teacher_count = FormTeacherAssignment.query.filter(or_(*fta_filters)).count()

    # 5. Students, Enrollments, Placements
    student_ids = [st.id for st in Student.query.filter(Student.school_id == sid).all()]
    enrollment_ids: List[int] = []
    enrollment_filters = []
    if student_ids:
        enrollment_filters.append(StudentEnrollment.student_id.in_(student_ids))
    if session_ids:
        enrollment_filters.append(StudentEnrollment.academic_session_id.in_(session_ids))
    if enrollment_filters:
        enrollment_ids = [
            e.id for e in StudentEnrollment.query.filter(or_(*enrollment_filters)).all()
        ]
    enrollment_count = len(enrollment_ids)

    placement_count = 0
    placement_filters = []
    if enrollment_ids:
        placement_filters.append(StudentTermPlacement.student_enrollment_id.in_(enrollment_ids))
    if class_ids:
        placement_filters.append(StudentTermPlacement.school_class_id.in_(class_ids))
    if term_ids:
        placement_filters.append(StudentTermPlacement.academic_term_id.in_(term_ids))
    if placement_filters:
        placement_count = StudentTermPlacement.query.filter(or_(*placement_filters)).count()

    # 6. Scores, Audits, Runs, Results
    raw_scores_count = 0
    score_filters = []
    if student_ids:
        score_filters.append(StudentSubjectScore.student_id.in_(student_ids))
    if offering_ids:
        score_filters.append(StudentSubjectScore.class_subject_offering_id.in_(offering_ids))
    if school_user_ids:
        score_filters.append(StudentSubjectScore.entered_by.in_(school_user_ids))
        score_filters.append(StudentSubjectScore.updated_by.in_(school_user_ids))
    if score_filters:
        raw_scores_count = StudentSubjectScore.query.filter(or_(*score_filters)).count()

    audit_filters = [StudentSubjectScoreAudit.school_id == sid]
    if student_ids:
        audit_filters.append(StudentSubjectScoreAudit.student_id.in_(student_ids))
    if offering_ids:
        audit_filters.append(StudentSubjectScoreAudit.class_subject_offering_id.in_(offering_ids))
    if school_user_ids:
        audit_filters.append(StudentSubjectScoreAudit.changed_by.in_(school_user_ids))
    score_audit_count = StudentSubjectScoreAudit.query.filter(or_(*audit_filters)).count()

    run_filters = [ResultComputationRun.school_id == sid]
    if session_ids:
        run_filters.append(ResultComputationRun.academic_session_id.in_(session_ids))
    if term_ids:
        run_filters.append(ResultComputationRun.academic_term_id.in_(term_ids))
    if class_ids:
        run_filters.append(ResultComputationRun.school_class_id.in_(class_ids))
    run_ids = [r.id for r in ResultComputationRun.query.filter(or_(*run_filters)).all()]
    computation_run_count = len(run_ids)

    term_result_count = 0
    tr_filters = []
    if student_ids:
        tr_filters.append(StudentTermResult.student_id.in_(student_ids))
    if run_ids:
        tr_filters.append(StudentTermResult.computation_run_id.in_(run_ids))
    if enrollment_ids:
        tr_filters.append(StudentTermResult.student_enrollment_id.in_(enrollment_ids))
    if tr_filters:
        term_result_count = StudentTermResult.query.filter(or_(*tr_filters)).count()

    subject_result_count = 0
    sr_filters = []
    if student_ids:
        sr_filters.append(StudentSubjectResult.student_id.in_(student_ids))
    if run_ids:
        sr_filters.append(StudentSubjectResult.computation_run_id.in_(run_ids))
    if offering_ids:
        sr_filters.append(StudentSubjectResult.class_subject_offering_id.in_(offering_ids))
    if subject_ids:
        sr_filters.append(StudentSubjectResult.subject_id.in_(subject_ids))
    if sr_filters:
        subject_result_count = StudentSubjectResult.query.filter(or_(*sr_filters)).count()

    # 7. Configurations & Grading Bands
    result_cfg_count = SchoolResultConfiguration.query.filter(
        SchoolResultConfiguration.school_id == sid
    ).count()

    grading_band_count = ResultGradingBand.query.filter(
        ResultGradingBand.school_id == sid
    ).count()

    # 8. Psychomotor Skills & Evaluations
    psychomotor_skill_count = PsychomotorSkill.query.filter(
        PsychomotorSkill.school_id == sid
    ).count()

    psychomotor_eval_count = StudentPsychomotorEvaluation.query.filter(
        StudentPsychomotorEvaluation.school_id == sid
    ).count()

    # 9. Suspensions, Scratch Cards, Verification Codes
    suspension_count = ScoreEntrySuspension.query.filter(
        ScoreEntrySuspension.school_id == sid
    ).count()

    scratch_card_rows = (
        db.session.query(ScratchCard.status, func.count(ScratchCard.id))
        .filter(ScratchCard.school_id == sid)
        .group_by(ScratchCard.status)
        .all()
    )
    scratch_cards_by_status = {status: count for status, count in scratch_card_rows}
    scratch_card_count = sum(scratch_cards_by_status.values())
    scratch_cards_used_at_least_once = ScratchCard.query.filter(
        ScratchCard.school_id == sid,
        ScratchCard.usage_count > 0,
        ScratchCard.first_used_at.isnot(None),
        ScratchCard.last_used_at.isnot(None),
    ).count()
    scratch_cards_inconsistent_usage = ScratchCard.query.filter(
        ScratchCard.school_id == sid,
        (
            ((ScratchCard.usage_count == 0) & (ScratchCard.first_used_at.isnot(None) | ScratchCard.last_used_at.isnot(None)))
            | ((ScratchCard.usage_count > 0) & (ScratchCard.first_used_at.is_(None) | ScratchCard.last_used_at.is_(None)))
        ),
    ).count()

    vc_filters = [VerificationCode.school_id == sid]
    if school_user_ids:
        vc_filters.append(VerificationCode.user_id.in_(school_user_ids))
    verification_code_count = VerificationCode.query.filter(or_(*vc_filters)).count()

    # Any SchoolAccessCode rows linked to school-scoped users (issuer/revoker FKs)
    school_user_access_code_count = 0
    if school_user_ids:
        school_user_access_code_count = SchoolAccessCode.query.filter(
            or_(
                SchoolAccessCode.issuer_id.in_(school_user_ids),
                SchoolAccessCode.revoked_by_id.in_(school_user_ids),
            )
        ).count()

    # 10. School Access Code Redemptions (uq_school_access_code_redemptions_school_id
    # enforces max 1 row per school_id; fetch .all() defensively to avoid masking any anomaly)
    redemptions = (
        SchoolAccessCodeRedemption.query.filter(
            SchoolAccessCodeRedemption.school_id == sid
        )
        .order_by(SchoolAccessCodeRedemption.id.asc())
        .all()
    )
    redemptions_list: List[Dict[str, Any]] = []
    for redemption in redemptions:
        r_entry: Dict[str, Any] = {
            "redemption_id": redemption.id,
            "access_code_id": redemption.access_code_id,
            "application_id": redemption.application_id,
            "redeemed_at": redemption.redeemed_at.isoformat() if redemption.redeemed_at else None,
        }
        if include_pii:
            r_entry["applicant_email"] = redemption.redeemed_by_applicant_email
        redemptions_list.append(r_entry)
    redemption_info: Optional[Dict[str, Any]] = redemptions_list[0] if redemptions_list else None

    # 11. School Registration Applications
    reg_app_filters = [
        SchoolRegistrationApplication.created_school_id == sid,
        func.lower(func.trim(SchoolRegistrationApplication.school_email)) == school.email.lower().strip(),
    ]
    if school_user_ids:
        reg_app_filters.append(SchoolRegistrationApplication.created_principal_id.in_(school_user_ids))
        reg_app_filters.append(SchoolRegistrationApplication.reviewed_by_user_id.in_(school_user_ids))
    reg_apps = SchoolRegistrationApplication.query.filter(or_(*reg_app_filters)).all()
    reg_app_info = []
    for reg_app in reg_apps:
        entry: Dict[str, Any] = {
            "id": reg_app.id,
            "status": reg_app.status,
            "access_code_id": reg_app.access_code_id,
            "created_school_id": reg_app.created_school_id,
            "created_principal_id": reg_app.created_principal_id,
            "created_at": reg_app.created_at.isoformat() if reg_app.created_at else None,
            "reviewed_at": reg_app.reviewed_at.isoformat() if reg_app.reviewed_at else None,
        }
        if include_pii:
            entry["applicant_email"] = reg_app.applicant_email
        reg_app_info.append(entry)

    # Owner details (without passwords; PII omitted unless include_pii=True)
    owner_info = None
    if school.owner_id:
        owner_user = db.session.get(User, school.owner_id)
        if owner_user:
            owner_info = {
                "owner_id": owner_user.id,
                "owner_is_active": owner_user.is_active,
                "owner_school_id": owner_user.school_id,
            }
            if include_pii:
                owner_info["owner_email"] = owner_user.email
                owner_info["owner_name"] = owner_user.full_name

    result: Dict[str, Any] = {
        "id": school.id,
        "name": school.name,
        "is_active": school.is_active,
        "owner_id": school.owner_id,
        "ownership_is_null": school.owner_id is None,
        "owner_info": owner_info,
        "access_code_id": school.access_code_id,
        "user_count_total": len(school_users),
        "user_role_count": user_role_total,
        "user_counts_by_role": user_counts_by_role,
        "school_user_access_code_count": school_user_access_code_count,
        "student_count": len(student_ids),
        "session_count": len(session_ids),
        "term_count": term_count,
        "class_count": len(class_ids),
        "subject_count": len(subject_ids),
        "offering_count": offering_count,
        "subject_teacher_assignment_count": subject_teacher_count,
        "form_teacher_assignment_count": form_teacher_count,
        "enrollment_count": enrollment_count,
        "placement_count": placement_count,
        "raw_score_count": raw_scores_count,
        "score_audit_count": score_audit_count,
        "computation_run_count": computation_run_count,
        "term_result_count": term_result_count,
        "subject_result_count": subject_result_count,
        "result_config_count": result_cfg_count,
        "grading_band_count": grading_band_count,
        "psychomotor_skill_count": psychomotor_skill_count,
        "psychomotor_eval_count": psychomotor_eval_count,
        "suspension_count": suspension_count,
        "scratch_card_count": scratch_card_count,
        "scratch_cards_by_status": scratch_cards_by_status,
        "scratch_cards_used_at_least_once": scratch_cards_used_at_least_once,
        "scratch_cards_inconsistent_usage": scratch_cards_inconsistent_usage,
        "verification_code_count": verification_code_count,
        "redemption_count": len(redemptions_list),
        "redemptions": redemptions_list,
        "redemption": redemption_info,
        "registration_applications": reg_app_info,
    }
    if include_pii:
        result["email"] = school.email
        result["phone"] = school.phone
        result["address"] = school.address

    return result


def audit_platform_records(include_pii: bool = False) -> Dict[str, Any]:
    """
    Inspects platform-level records that must remain untouched.
    When include_pii is False (default), personal details (email, full_name)
    for global SUPER_ADMIN accounts are omitted.
    """
    # 1. Global SUPER_ADMIN users
    super_admin_role = Role.query.filter_by(name="SUPER_ADMIN").first()
    sa_users = []
    if super_admin_role:
        sa_user_roles = UserRole.query.filter(
            UserRole.role_id == super_admin_role.id,
            UserRole.school_id.is_(None),
        ).all()
        for ur in sa_user_roles:
            u = db.session.get(User, ur.user_id)
            if u and u.school_id is None:
                sa_entry: Dict[str, Any] = {
                    "id": u.id,
                    "is_active": u.is_active,
                }
                if include_pii:
                    sa_entry["email"] = u.email
                    sa_entry["full_name"] = u.full_name
                sa_users.append(sa_entry)

    # 2. Global roles & permissions
    roles_count = Role.query.count()
    permissions_count = Permission.query.count()
    role_permissions_count = RolePermission.query.count()

    # 3. Platform School Access Codes
    access_codes_by_status = (
        db.session.query(SchoolAccessCode.status, func.count(SchoolAccessCode.id))
        .group_by(SchoolAccessCode.status)
        .all()
    )
    access_code_counts = {status: count for status, count in access_codes_by_status}

    # 4. School Access Code Redemptions
    total_redemptions = SchoolAccessCodeRedemption.query.count()

    # 5. School Registration Applications
    reg_apps_by_status = (
        db.session.query(SchoolRegistrationApplication.status, func.count(SchoolRegistrationApplication.id))
        .group_by(SchoolRegistrationApplication.status)
        .all()
    )
    reg_app_counts = {status: count for status, count in reg_apps_by_status}

    return {
        "global_super_admins": sa_users,
        "total_roles": roles_count,
        "total_permissions": permissions_count,
        "total_role_permissions": role_permissions_count,
        "access_codes_by_status": access_code_counts,
        "total_access_code_redemptions": total_redemptions,
        "registration_applications_by_status": reg_app_counts,
    }


def run_audit(include_pii: bool = False) -> None:
    # Verify configured database URL BEFORE create_app() and db extension initialization.
    configured_db_uri = resolve_configured_database_url()
    target_info = verify_database_target(configured_db_uri)

    app = create_app()
    audit_succeeded = False
    cleanup_errors: List[str] = []

    with app.app_context():
        try:
            # Re-verify resolved runtime database URI before issuing any query.
            runtime_db_uri = app.config.get("SQLALCHEMY_DATABASE_URI") or ""
            target_info = verify_database_target(runtime_db_uri)

            # Enforce controlled PostgreSQL READ ONLY transaction.
            db.session.execute(text("SET TRANSACTION READ ONLY"))
            tx_read_only = db.session.execute(text("SHOW transaction_read_only")).scalar()
            if str(tx_read_only or "").strip().lower() != "on":
                raise RuntimeError(
                    f"SAFETY ABORT: Expected PostgreSQL transaction_read_only='on', got '{tx_read_only}'."
                )

            alembic_rev = verify_alembic_revision()

            print("=" * 70)
            print("ACADEMIXHIVE LIVE RENDER DATABASE AUDIT (READ-ONLY)")
            print("=" * 70)
            print(f"Target Host      : {target_info['host']}")
            print(f"Database Name    : {target_info['database']}")
            print(f"Driver           : {target_info['driver']}")
            print(f"SSL Mode         : {target_info['sslmode']}")
            print(f"Transaction Mode : READ ONLY (verified: {tx_read_only})")
            print(f"Report Mode      : {'INCLUDE PII (EXPLICIT)' if include_pii else 'SAFE NON-PII (REDACTED)'}")
            print(f"Alembic Revision : {alembic_rev} (VERIFIED HEAD)")
            print("=" * 70)

            # 1. Audit Schools
            schools = School.query.order_by(School.id.asc()).all()
            print(f"\nTotal Schools Found in Database: {len(schools)}\n")

            for school in schools:
                inv = audit_school(school, include_pii=include_pii)

                print(f"--- School ID: {inv['id']} | Name: {inv['name']} ---")
                if include_pii:
                    print(f"  Email            : {inv.get('email')}")
                    print(f"  Phone            : {inv.get('phone')}")
                    print(f"  Address          : {inv.get('address')}")
                print(f"  Is Active        : {inv['is_active']}")
                print(f"  Owner ID         : {inv['owner_id']} (Ownership is NULL: {inv['ownership_is_null']})")
                if inv['owner_info']:
                    if include_pii:
                        print(
                            f"  Owner Details    : ID={inv['owner_info']['owner_id']} | "
                            f"Email={inv['owner_info'].get('owner_email')} | "
                            f"Name={inv['owner_info'].get('owner_name')} | "
                            f"Active={inv['owner_info']['owner_is_active']}"
                        )
                    else:
                        print(
                            f"  Owner Details    : ID={inv['owner_info']['owner_id']} | "
                            f"Active={inv['owner_info']['owner_is_active']} | "
                            f"School ID={inv['owner_info']['owner_school_id']} [PII redacted]"
                        )
                print(f"  Access Code ID   : {inv['access_code_id']}")
                print(f"  Users Count      : {inv['user_count_total']} (UserRoles: {inv['user_role_count']}, By Role: {inv['user_counts_by_role']})")
                print(f"  Students Count   : {inv['student_count']}")
                print(f"  Sessions/Terms   : {inv['session_count']} sessions, {inv['term_count']} terms")
                print(f"  Classes/Subjects : {inv['class_count']} classes, {inv['subject_count']} subjects, {inv['offering_count']} offerings")
                print(f"  Teacher Assigns  : {inv['subject_teacher_assignment_count']} subject-teacher, {inv['form_teacher_assignment_count']} form-teacher")
                print(f"  Enroll/Placement : {inv['enrollment_count']} enrollments, {inv['placement_count']} placements")
                print(f"  Scores/Audits    : {inv['raw_score_count']} raw scores, {inv['score_audit_count']} score audits")
                print(f"  Runs/Results     : {inv['computation_run_count']} runs, {inv['term_result_count']} term results, {inv['subject_result_count']} subject results")
                print(f"  Config/Bands     : {inv['result_config_count']} result configs, {inv['grading_band_count']} grading bands")
                print(f"  Psychomotor      : {inv['psychomotor_skill_count']} skills, {inv['psychomotor_eval_count']} evaluations")
                print(f"  Suspensions      : {inv['suspension_count']}")
                print(
                    f"  Scratch Cards    : {inv['scratch_card_count']} total "
                    f"(By Status: {inv['scratch_cards_by_status']} | "
                    f"Used (>=1x): {inv['scratch_cards_used_at_least_once']} | "
                    f"Inconsistent Usage: {inv['scratch_cards_inconsistent_usage']})"
                )
                print(f"  Verification Code: {inv['verification_code_count']} | User-Issued Codes: {inv['school_user_access_code_count']}")
                print(f"  Redemptions      : count={inv['redemption_count']} | records={inv['redemptions']}")
                print(f"  Registration Apps: {inv['registration_applications']}")
                print()

            # 2. Audit Platform Data
            platform_data = audit_platform_records(include_pii=include_pii)
            print("=" * 70)
            print("PLATFORM-LEVEL DATA INVENTORY (MUST BE PRESERVED)")
            print("=" * 70)
            print(f"Global SUPER_ADMIN Accounts : {len(platform_data['global_super_admins'])}")
            for sa in platform_data['global_super_admins']:
                if include_pii:
                    print(
                        f"  - ID: {sa['id']} | Email: {sa.get('email')} | "
                        f"Name: {sa.get('full_name')} | Active: {sa['is_active']}"
                    )
                else:
                    print(f"  - ID: {sa['id']} | Active: {sa['is_active']} [PII redacted]")
            print(f"System Roles (Catalog)      : {platform_data['total_roles']}")
            print(f"System Permissions (Catalog): {platform_data['total_permissions']}")
            print(f"System Role-Permission Map  : {platform_data['total_role_permissions']}")
            print(f"Platform Access Codes       : {platform_data['access_codes_by_status']}")
            print(f"Access Code Redemptions     : {platform_data['total_access_code_redemptions']}")
            print(f"Registration Applications   : {platform_data['registration_applications_by_status']}")
            print(
                "Financial/Wallet Note       : Separate ScratchCardPurchase, "
                "ScratchCardRedemption, wallet balance, wallet transaction, financial transaction, "
                "and financial transaction entry tables do not exist in app.models; "
                "ScratchCard lifecycle/usage metrics and SchoolAccessCodeRedemption counts are reported above."
            )
            print("=" * 70)
            audit_succeeded = True
        finally:
            # Attempt EVERY cleanup operation even if an earlier cleanup step fails;
            # never silently swallow cleanup errors.
            cleanup_steps = (
                ("db.session.rollback()", db.session.rollback),
                ("db.session.close()", db.session.close),
                ("db.session.remove()", db.session.remove),
                ("db.engine.dispose()", db.engine.dispose),
            )
            for step_name, step_fn in cleanup_steps:
                try:
                    step_fn()
                except Exception as cleanup_exc:
                    cleanup_errors.append(
                        f"{step_name} failed ({type(cleanup_exc).__name__})"
                    )

            if cleanup_errors:
                print("\nCLEANUP ERRORS ENCOUNTERED:", file=sys.stderr)
                for err in cleanup_errors:
                    print(f"  - {err}", file=sys.stderr)

    if cleanup_errors and audit_succeeded:
        raise RuntimeError(
            "Audit queries completed, but cleanup failed: "
            + "; ".join(cleanup_errors)
        )
    if not cleanup_errors and audit_succeeded:
        print(
            "\nAudit completed cleanly. Read-only transaction rolled back, "
            "session closed/removed, and engine disposed. Zero modifications made."
        )


def main():
    parser = argparse.ArgumentParser(
        description="AcademixHive Live Render Database Audit (Strictly Read-Only)"
    )
    parser.add_argument(
        "--include-pii",
        action="store_true",
        help="Include personal email/name/phone/address fields in output (omitted by default).",
    )
    args = parser.parse_args()

    try:
        run_audit(include_pii=args.include_pii)
    except Exception as e:
        print(f"\nAUDIT HALTED: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
