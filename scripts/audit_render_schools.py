"""
Live Render Database Cleanup Audit Script (STRICTLY READ-ONLY)

Inspects the live Render PostgreSQL database and produces a verified inventory
of all Schools, their ownership, and their dependent records so we can identify
disposable test Schools while ensuring the preservation of the global SUPER_ADMIN
account and all platform-level data.

Strict Safety Rules:
1. Target Verification:
   - Host must be an external Render PostgreSQL host (*.render.com or dpg-*).
   - Refuses execution if host is localhost, loopback, or local machine.
   - Database name must be exactly 'donec'.
   - Driver must be postgresql+psycopg.
   - Current Alembic revision must be 'c5d6e7f8a9b0'.
2. Read-Only Enforcement:
   - Sets transaction to READ ONLY on PostgreSQL connection.
   - Executes only SELECT queries and SQLAlchemy inspection.
   - Absolutely NO mutations, deletions, updates, schema alterations, or seed operations.
   - Cleanly closes/rolls back the read-only transaction upon completion.
3. Zero Secret Leakage:
   - Reports record counts only.
   - Never logs passwords, hashes, tokens, access-code secrets, PINs, or credentials.
"""

import os
import sys
from datetime import datetime
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

# Ensure project root is in sys.path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from sqlalchemy import func, text
from sqlalchemy.engine import make_url

from app import create_app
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

    # Validate Render external host pattern
    if not (host.endswith(".render.com") or host.startswith("dpg-")):
        raise RuntimeError(
            f"SAFETY ABORT: Host '{host}' does not appear to be a Render PostgreSQL host. "
            "Expected hostname matching '*.render.com' or 'dpg-*'."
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


def audit_school(school: School) -> Dict[str, Any]:
    """Audits a single school and counts all its dependent records."""
    sid = school.id

    # 1. School-scoped users and their role breakdown
    school_users = User.query.filter(User.school_id == sid).all()
    school_user_ids = [u.id for u in school_users]
    user_counts_by_role: Dict[str, int] = {}
    if school_user_ids:
        user_roles = (
            db.session.query(Role.name, func.count(UserRole.id))
            .join(UserRole, UserRole.role_id == Role.id)
            .filter(UserRole.user_id.in_(school_user_ids))
            .group_by(Role.name)
            .all()
        )
        for role_name, count in user_roles:
            user_counts_by_role[role_name] = count

    # 2. Academic Sessions & Terms
    session_ids = [s.id for s in AcademicSession.query.filter(AcademicSession.school_id == sid).all()]
    term_count = 0
    term_ids: List[int] = []
    if session_ids:
        term_objs = AcademicTerm.query.filter(AcademicTerm.academic_session_id.in_(session_ids)).all()
        term_count = len(term_objs)
        term_ids = [t.id for t in term_objs]

    # 3. Classes & Subjects
    class_ids = [c.id for c in SchoolClass.query.filter(SchoolClass.school_id == sid).all()]
    subject_ids = [s.id for s in Subject.query.filter(Subject.school_id == sid).all()]

    # 4. Offerings & Teacher Assignments
    offering_count = 0
    if class_ids and subject_ids and term_ids:
        offering_count = ClassSubjectOffering.query.filter(
            ClassSubjectOffering.school_class_id.in_(class_ids),
            ClassSubjectOffering.subject_id.in_(subject_ids),
            ClassSubjectOffering.academic_term_id.in_(term_ids),
        ).count()

    subject_teacher_count = 0
    form_teacher_count = 0
    if school_user_ids:
        subject_teacher_count = SubjectTeacherAssignment.query.filter(
            SubjectTeacherAssignment.teacher_id.in_(school_user_ids)
        ).count()
        form_teacher_count = FormTeacherAssignment.query.filter(
            FormTeacherAssignment.teacher_id.in_(school_user_ids)
        ).count()

    # 5. Students, Enrollments, Placements
    student_ids = [st.id for st in Student.query.filter(Student.school_id == sid).all()]
    enrollment_count = 0
    if student_ids and session_ids:
        enrollment_count = StudentEnrollment.query.filter(
            StudentEnrollment.student_id.in_(student_ids),
            StudentEnrollment.academic_session_id.in_(session_ids),
        ).count()

    placement_count = 0
    if class_ids and term_ids:
        placement_count = StudentTermPlacement.query.filter(
            StudentTermPlacement.school_class_id.in_(class_ids),
            StudentTermPlacement.academic_term_id.in_(term_ids),
        ).count()

    # 6. Scores, Audits, Runs, Results
    raw_scores_count = 0
    if student_ids:
        raw_scores_count = StudentSubjectScore.query.filter(
            StudentSubjectScore.student_id.in_(student_ids)
        ).count()

    score_audit_count = StudentSubjectScoreAudit.query.filter(
        StudentSubjectScoreAudit.school_id == sid
    ).count()

    computation_run_count = ResultComputationRun.query.filter(
        ResultComputationRun.school_id == sid
    ).count()

    term_result_count = 0
    subject_result_count = 0
    if student_ids:
        term_result_count = StudentTermResult.query.filter(
            StudentTermResult.student_id.in_(student_ids)
        ).count()
        subject_result_count = StudentSubjectResult.query.filter(
            StudentSubjectResult.student_id.in_(student_ids)
        ).count()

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

    scratch_card_count = ScratchCard.query.filter(
        ScratchCard.school_id == sid
    ).count()

    verification_code_count = VerificationCode.query.filter(
        VerificationCode.school_id == sid
    ).count()

    # 10. School Access Code Redemption
    redemption = SchoolAccessCodeRedemption.query.filter(
        SchoolAccessCodeRedemption.school_id == sid
    ).first()
    redemption_info: Optional[Dict[str, Any]] = None
    if redemption:
        redemption_info = {
            "redemption_id": redemption.id,
            "access_code_id": redemption.access_code_id,
            "applicant_email": redemption.redeemed_by_applicant_email,
            "redeemed_at": redemption.redeemed_at.isoformat() if redemption.redeemed_at else None,
        }

    # 11. School Registration Applications
    reg_apps = SchoolRegistrationApplication.query.filter(
        (SchoolRegistrationApplication.created_school_id == sid) |
        (func.lower(func.trim(SchoolRegistrationApplication.school_email)) == school.email.lower().strip())
    ).all()
    reg_app_info = [
        {
            "id": app.id,
            "status": app.status,
            "applicant_email": app.applicant_email,
            "created_at": app.created_at.isoformat() if app.created_at else None,
            "reviewed_at": app.reviewed_at.isoformat() if app.reviewed_at else None,
        }
        for app in reg_apps
    ]

    # Owner details (without passwords)
    owner_info = None
    if school.owner_id:
        owner_user = db.session.get(User, school.owner_id)
        if owner_user:
            owner_info = {
                "owner_id": owner_user.id,
                "owner_email": owner_user.email,
                "owner_name": owner_user.full_name,
                "owner_school_id": owner_user.school_id,
            }

    return {
        "id": school.id,
        "name": school.name,
        "email": school.email,
        "phone": school.phone,
        "address": school.address,
        "is_active": school.is_active,
        "owner_id": school.owner_id,
        "ownership_is_null": school.owner_id is None,
        "owner_info": owner_info,
        "access_code_id": school.access_code_id,
        "user_count_total": len(school_users),
        "user_counts_by_role": user_counts_by_role,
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
        "verification_code_count": verification_code_count,
        "redemption": redemption_info,
        "registration_applications": reg_app_info,
    }


def audit_platform_records() -> Dict[str, Any]:
    """Inspects platform-level records that must remain untouched."""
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
                sa_users.append({
                    "id": u.id,
                    "email": u.email,
                    "full_name": u.full_name,
                    "is_active": u.is_active,
                })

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


def run_audit() -> None:
    app = create_app()
    with app.app_context():
        # Set session to READ ONLY
        db.session.execute(text("SET TRANSACTION READ ONLY"))

        db_uri = app.config.get("SQLALCHEMY_DATABASE_URI") or ""
        target_info = verify_database_target(db_uri)
        alembic_rev = verify_alembic_revision()

        print("=" * 70)
        print("DONEC LIVE RENDER DATABASE AUDIT (READ-ONLY)")
        print("=" * 70)
        print(f"Target Host      : {target_info['host']}")
        print(f"Database Name    : {target_info['database']}")
        print(f"Driver           : {target_info['driver']}")
        print(f"SSL Mode         : {target_info['sslmode']}")
        print(f"Alembic Revision : {alembic_rev} (VERIFIED HEAD)")
        print("=" * 70)

        # 1. Audit Schools
        schools = School.query.order_by(School.id.asc()).all()
        print(f"\nTotal Schools Found in Database: {len(schools)}\n")

        school_inventories = []
        for school in schools:
            inv = audit_school(school)
            school_inventories.append(inv)

            print(f"--- School ID: {inv['id']} | Name: {inv['name']} ---")
            print(f"  Email            : {inv['email']}")
            print(f"  Is Active        : {inv['is_active']}")
            print(f"  Owner ID         : {inv['owner_id']} (Ownership is NULL: {inv['ownership_is_null']})")
            if inv['owner_info']:
                print(f"  Owner Email      : {inv['owner_info']['owner_email']} (Name: {inv['owner_info']['owner_name']})")
            print(f"  Access Code ID   : {inv['access_code_id']}")
            print(f"  Users Count      : {inv['user_count_total']} (By Role: {inv['user_counts_by_role']})")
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
            print(f"  Scratch Cards    : {inv['scratch_card_count']}")
            print(f"  Verification Code: {inv['verification_code_count']}")
            print(f"  Redemption Info  : {inv['redemption']}")
            print(f"  Registration Apps: {inv['registration_applications']}")
            print()

        # 2. Audit Platform Data
        platform_data = audit_platform_records()
        print("=" * 70)
        print("PLATFORM-LEVEL DATA INVENTORY (MUST BE PRESERVED)")
        print("=" * 70)
        print(f"Global SUPER_ADMIN Accounts : {len(platform_data['global_super_admins'])}")
        for sa in platform_data['global_super_admins']:
            print(f"  - ID: {sa['id']} | Email: {sa['email']} | Name: {sa['full_name']} | Active: {sa['is_active']}")
        print(f"Global Roles                : {platform_data['total_roles']}")
        print(f"Global Permissions          : {platform_data['total_permissions']}")
        print(f"Role-Permission Mappings    : {platform_data['total_role_permissions']}")
        print(f"Platform Access Codes       : {platform_data['access_codes_by_status']}")
        print(f"Access Code Redemptions     : {platform_data['total_access_code_redemptions']}")
        print(f"Registration Applications   : {platform_data['registration_applications_by_status']}")
        print("=" * 70)

        # Rollback cleanly to ensure zero persistence of any temporary session state
        db.session.rollback()
        print("\nAudit completed cleanly. Read-only transaction rolled back. Zero modifications made.")


def main():
    try:
        run_audit()
    except Exception as e:
        print(f"\nAUDIT HALTED: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
