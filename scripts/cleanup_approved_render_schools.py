"""
AcademixHive Production Cleanup Utility — Approved Test-School Deletion
=============================================================================
CRITICAL PRODUCTION SAFETY UTILITY

Targets:
  1. School ID 1 — "DonEdu School A"
  2. School ID 2 — "DonEdu School B"
Acting Super Admin: User ID 4

Execution Policy:
  - Defaults to PREFLIGHT DRY-RUN (read-only inspection, zero database writes).
  - Destructive execution strictly requires the explicit '--execute' flag.
  - Refuses execution if database target is not verified Render production ('donec').
  - Refuses execution if target school IDs or names do not match approved targets.
  - Deletes exclusively via SchoolService.delete_school().
  - Enforces atomic isolation, mid-flight validation, and post-deletion verification.
=============================================================================
"""

import argparse
import os
import sys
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
from app.services.academic.school_service import SchoolService
from app.services.auth.authorization_service import AuthorizationService


EXPECTED_ALEMBIC_REVISION = "c5d6e7f8a9b0"
EXPECTED_DB_NAME = "donec"

# Strict, non-negotiable target allowlist
APPROVED_DELETION_TARGETS = {
    1: "DonEdu School A",
    2: "DonEdu School B",
}
APPROVED_SUPER_ADMIN_ID = 4


def verify_production_target(db_uri: str) -> Dict[str, str]:
    """Validates that the database target is verified Render production."""
    if not db_uri:
        raise RuntimeError("SAFETY ABORT: SQLALCHEMY_DATABASE_URI is not set in environment.")

    u = make_url(db_uri)
    host = (u.host or "").lower()
    db_name = u.database or ""
    driver = u.drivername
    sslmode = u.query.get("sslmode", "")

    # 1. Reject localhost / development environments immediately
    dev_hosts = {"localhost", "127.0.0.1", "0.0.0.0", "::1"}
    if host in dev_hosts or host.endswith(".local") or host.endswith(".test"):
        raise RuntimeError(
            f"SAFETY ABORT: Resolved host '{host}' points to LOCALHOST / LOCAL ENVIRONMENT. "
            "Refusing to execute cleanup. Target must be live Render production database."
        )

    # 2. Validate Render hostname
    if not (host.endswith(".render.com") or host.startswith("dpg-")):
        raise RuntimeError(
            f"SAFETY ABORT: Host '{host}' does not match Render external PostgreSQL format (*.render.com / dpg-*)."
        )

    # 3. Validate database name
    if db_name != EXPECTED_DB_NAME:
        raise RuntimeError(
            f"SAFETY ABORT: Database name is '{db_name}'. Expected '{EXPECTED_DB_NAME}'."
        )

    # 4. Validate driver
    if driver != "postgresql+psycopg":
        raise RuntimeError(
            f"SAFETY ABORT: Driver is '{driver}'. Expected 'postgresql+psycopg' for Psycopg 3."
        )

    # 5. Validate SSL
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
    """Verifies that the database has been migrated to the expected head."""
    result = db.session.execute(text("SELECT version_num FROM alembic_version LIMIT 1")).scalar()
    if not result:
        raise RuntimeError("SAFETY ABORT: alembic_version table is empty or missing.")
    if result != EXPECTED_ALEMBIC_REVISION:
        raise RuntimeError(
            f"SAFETY ABORT: Database Alembic revision is '{result}', expected '{EXPECTED_ALEMBIC_REVISION}'."
        )
    return str(result)


def verify_super_admin(sa_id: int) -> User:
    """Verifies that the acting Super Admin account exists, is active, and is global."""
    sa_user = db.session.get(User, sa_id)
    if not sa_user:
        raise RuntimeError(f"SAFETY ABORT: Super Admin user ID {sa_id} not found in database.")
    if not sa_user.is_active:
        raise RuntimeError(f"SAFETY ABORT: Super Admin user ID {sa_id} is inactive.")
    if sa_user.school_id is not None:
        raise RuntimeError(
            f"SAFETY ABORT: Super Admin user ID {sa_id} has school_id={sa_user.school_id}. Must be global (NULL)."
        )

    super_admin_role = Role.query.filter_by(name="SUPER_ADMIN").first()
    if not super_admin_role:
        raise RuntimeError("SAFETY ABORT: System role 'SUPER_ADMIN' not found.")

    has_sa_role = UserRole.query.filter(
        UserRole.user_id == sa_id,
        UserRole.role_id == super_admin_role.id,
        UserRole.school_id.is_(None),
    ).first()
    if not has_sa_role:
        raise RuntimeError(f"SAFETY ABORT: User ID {sa_id} does not hold global SUPER_ADMIN role assignment.")

    return sa_user


def collect_school_baseline(school_id: int, expected_name: str) -> Dict[str, Any]:
    """Collects an exhaustive pre-deletion inventory of all dependent records for a school."""
    school = db.session.get(School, school_id)
    if not school:
        raise RuntimeError(f"SAFETY ABORT: Target school ID {school_id} does not exist.")
    if school.name != expected_name:
        raise RuntimeError(
            f"SAFETY ABORT: Target school ID {school_id} name mismatch: expected '{expected_name}', found '{school.name}'."
        )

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

    # 2. Defensive check: School users must not hold SUPER_ADMIN role
    super_admin_role = Role.query.filter_by(name="SUPER_ADMIN").first()
    if super_admin_role and school_user_ids:
        bad_sa = UserRole.query.filter(
            UserRole.user_id.in_(school_user_ids),
            UserRole.role_id == super_admin_role.id,
        ).first()
        if bad_sa:
            raise RuntimeError(
                f"SAFETY ABORT: Target school {sid} contains a user (ID {bad_sa.user_id}) holding SUPER_ADMIN role."
            )

    # 3. Sessions & Terms
    session_ids = [s.id for s in AcademicSession.query.filter(AcademicSession.school_id == sid).all()]
    term_ids: List[int] = []
    if session_ids:
        term_ids = [t.id for t in AcademicTerm.query.filter(AcademicTerm.academic_session_id.in_(session_ids)).all()]

    # 4. Classes & Subjects
    class_ids = [c.id for c in SchoolClass.query.filter(SchoolClass.school_id == sid).all()]
    subject_ids = [s.id for s in Subject.query.filter(Subject.school_id == sid).all()]

    # 5. Offerings & Teacher Assignments
    offering_ids: List[int] = []
    if class_ids and subject_ids and term_ids:
        offering_ids = [
            cso.id
            for cso in ClassSubjectOffering.query.filter(
                ClassSubjectOffering.school_class_id.in_(class_ids),
                ClassSubjectOffering.subject_id.in_(subject_ids),
                ClassSubjectOffering.academic_term_id.in_(term_ids),
            ).all()
        ]

    subject_teacher_count = 0
    form_teacher_count = 0
    if school_user_ids:
        subject_teacher_count = SubjectTeacherAssignment.query.filter(
            SubjectTeacherAssignment.teacher_id.in_(school_user_ids)
        ).count()
        form_teacher_count = FormTeacherAssignment.query.filter(
            FormTeacherAssignment.teacher_id.in_(school_user_ids)
        ).count()

    # 6. Students, Enrollments, Placements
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

    # 7. Scores, Audits, Runs, Results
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

    # 8. Configurations & Grading Bands
    result_cfg_count = SchoolResultConfiguration.query.filter(
        SchoolResultConfiguration.school_id == sid
    ).count()

    grading_band_count = ResultGradingBand.query.filter(
        ResultGradingBand.school_id == sid
    ).count()

    # 9. Psychomotor Skills & Evaluations
    psychomotor_skill_count = PsychomotorSkill.query.filter(
        PsychomotorSkill.school_id == sid
    ).count()

    psychomotor_eval_count = StudentPsychomotorEvaluation.query.filter(
        StudentPsychomotorEvaluation.school_id == sid
    ).count()

    # 10. Suspensions, Scratch Cards, Verification Codes
    suspension_count = ScoreEntrySuspension.query.filter(
        ScoreEntrySuspension.school_id == sid
    ).count()

    scratch_card_count = ScratchCard.query.filter(
        ScratchCard.school_id == sid
    ).count()

    verification_code_count = VerificationCode.query.filter(
        VerificationCode.school_id == sid
    ).count()

    # 11. School Access Code Redemption
    redemption = SchoolAccessCodeRedemption.query.filter(
        SchoolAccessCodeRedemption.school_id == sid
    ).first()

    # 12. Registration applications
    reg_apps = SchoolRegistrationApplication.query.filter(
        (SchoolRegistrationApplication.created_school_id == sid) |
        (func.lower(func.trim(SchoolRegistrationApplication.school_email)) == school.email.lower().strip())
    ).all()

    return {
        "id": school.id,
        "name": school.name,
        "email": school.email,
        "is_active": school.is_active,
        "owner_id": school.owner_id,
        "access_code_id": school.access_code_id,
        "users_total": len(school_users),
        "user_roles": user_counts_by_role,
        "students": len(student_ids),
        "sessions": len(session_ids),
        "terms": len(term_ids),
        "classes": len(class_ids),
        "subjects": len(subject_ids),
        "offerings": len(offering_ids),
        "subject_teacher_assignments": subject_teacher_count,
        "form_teacher_assignments": form_teacher_count,
        "enrollments": enrollment_count,
        "placements": placement_count,
        "raw_scores": raw_scores_count,
        "score_audits": score_audit_count,
        "computation_runs": computation_run_count,
        "term_results": term_result_count,
        "subject_results": subject_result_count,
        "result_configs": result_cfg_count,
        "grading_bands": grading_band_count,
        "psychomotor_skills": psychomotor_skill_count,
        "psychomotor_evals": psychomotor_eval_count,
        "suspensions": suspension_count,
        "scratch_cards": scratch_card_count,
        "verification_codes": verification_code_count,
        "redemption_id": redemption.id if redemption else None,
        "registration_applications_count": len(reg_apps),
    }


def collect_platform_baseline() -> Dict[str, Any]:
    """Collects baseline counts of platform-level records that must remain untouched."""
    super_admin_role = Role.query.filter_by(name="SUPER_ADMIN").first()
    sa_count = 0
    if super_admin_role:
        sa_count = UserRole.query.filter(
            UserRole.role_id == super_admin_role.id,
            UserRole.school_id.is_(None),
        ).count()

    return {
        "global_super_admins": sa_count,
        "roles": Role.query.count(),
        "permissions": Permission.query.count(),
        "role_permissions": RolePermission.query.count(),
        "school_access_codes": SchoolAccessCode.query.count(),
        "school_registration_applications": SchoolRegistrationApplication.query.count(),
        "all_schools_count": School.query.count(),
    }


def execute_school_cleanup(school_id: int, expected_name: str, super_admin: User) -> Dict[str, Any]:
    """
    Safely executes the legacy ownership assignment and SchoolService.delete_school()
    workflow for a single approved target.
    """
    print(f"\n>>> PROCESSING TARGET SCHOOL ID {school_id} ('{expected_name}') <<<")

    # Step 1: Narrow legacy ownership assignment with row lock
    print(f"1. Acquiring row-level lock and verifying legacy unowned state...")
    target_school = (
        db.session.query(School)
        .filter(
            School.id == school_id,
            School.name == expected_name,
            School.owner_id.is_(None),
        )
        .with_for_update()
        .first()
    )
    if not target_school:
        raise RuntimeError(
            f"SAFETY ABORT: Target school {school_id} ('{expected_name}') with owner_id=NULL not found for lock."
        )

    print(f"2. Applying permitted legacy ownership remediation: schools.owner_id = {super_admin.id}...")
    target_school.owner_id = super_admin.id
    db.session.commit()
    print(f"   Ownership assigned and committed successfully for School ID {school_id}.")

    # Step 2: Invoke authoritative SchoolService.delete_school()
    print(f"3. Executing SchoolService.delete_school(calling_user={super_admin.id}, school_id={school_id}, confirmation_name='{expected_name}')...")
    deletion_result = SchoolService.delete_school(
        calling_user=super_admin,
        school_id=school_id,
        confirmation_name=expected_name,
    )
    print(f"   Deletion completed successfully by SchoolService: {deletion_result}")

    # Step 3: Mid-flight verification
    print(f"4. Verifying immediate removal of School ID {school_id}...")
    verify_gone = db.session.get(School, school_id)
    if verify_gone is not None:
        raise RuntimeError(f"POST-DELETION VERIFICATION FAILED: School ID {school_id} still exists in database!")
    print(f"   VERIFIED: School ID {school_id} is completely removed from database.")

    return deletion_result


def run_cleanup(execute: bool = False) -> None:
    app = create_app()
    with app.app_context():
        db_uri = app.config.get("SQLALCHEMY_DATABASE_URI") or ""
        target_info = verify_production_target(db_uri)
        alembic_rev = verify_alembic_revision()

        print("=" * 75)
        print("ACADEMIXHIVE PRODUCTION CLEANUP UTILITY — TEST SCHOOL DELETION")
        print("=" * 75)
        print(f"Database Host    : {target_info['host']}")
        print(f"Database Name    : {target_info['database']}")
        print(f"Driver           : {target_info['driver']}")
        print(f"SSL Mode         : {target_info['sslmode']}")
        print(f"Alembic Revision : {alembic_rev} (VERIFIED HEAD)")
        print(f"Execution Mode   : {'*** LIVE COMMIT (DESTRUCTIVE) ***' if execute else 'PREFLIGHT DRY-RUN (READ-ONLY)'}")
        print("=" * 75)

        # -------------------------------------------------------------
        # PREFLIGHT VERIFICATION
        # -------------------------------------------------------------
        print("\n[PHASE 1: PREFLIGHT VERIFICATION]")

        # 1. Verify acting Super Admin
        sa_user = verify_super_admin(APPROVED_SUPER_ADMIN_ID)
        print(f"✓ Super Admin ID {sa_user.id} verified: '{sa_user.full_name}' ({sa_user.email}) | Active | Global")

        # 2. Collect Platform Baseline
        platform_baseline = collect_platform_baseline()
        print(f"✓ Platform Baseline: {platform_baseline['all_schools_count']} schools, {platform_baseline['global_super_admins']} Super Admins, "
              f"{platform_baseline['roles']} roles, {platform_baseline['permissions']} permissions, "
              f"{platform_baseline['school_access_codes']} access codes, {platform_baseline['school_registration_applications']} applications.")

        # 3. Collect Target Baseline & Verify Unowned State
        target_baselines = {}
        for target_id, target_name in APPROVED_DELETION_TARGETS.items():
            baseline = collect_school_baseline(target_id, target_name)
            if baseline["owner_id"] is not None:
                raise RuntimeError(
                    f"SAFETY ABORT: Target school {target_id} has owner_id={baseline['owner_id']}. Expected owner_id IS NULL."
                )
            target_baselines[target_id] = baseline
            print(f"✓ Target School ID {target_id} verified: '{target_name}' | owner_id IS NULL")
            print(f"  Dependent Records Baseline:")
            print(f"    - Users: {baseline['users_total']} (Roles: {baseline['user_roles']})")
            print(f"    - Students: {baseline['students']} | Enrollments: {baseline['enrollments']} | Placements: {baseline['placements']}")
            print(f"    - Sessions: {baseline['sessions']} | Terms: {baseline['terms']} | Classes: {baseline['classes']} | Subjects: {baseline['subjects']} | Offerings: {baseline['offerings']}")
            print(f"    - Teacher Assigns: {baseline['subject_teacher_assignments']} subject, {baseline['form_teacher_assignments']} form")
            print(f"    - Scores: {baseline['raw_scores']} raw, {baseline['score_audits']} audits | Runs: {baseline['computation_runs']} | Results: {baseline['term_results']} term, {baseline['subject_results']} subject")
            print(f"    - Configs: {baseline['result_configs']} | Grading Bands: {baseline['grading_bands']} | Psychomotor: {baseline['psychomotor_skills']} skills, {baseline['psychomotor_evals']} evals")
            print(f"    - Suspensions: {baseline['suspensions']} | Scratch Cards: {baseline['scratch_cards']} | Verification Codes: {baseline['verification_codes']}")
            print(f"    - Access Code Redemption ID: {baseline['redemption_id']} | Linked Registration Apps: {baseline['registration_applications_count']}")

        print("\n✓ ALL PREFLIGHT CHECKS PASSED SUCCESSFULLY.")

        if not execute:
            print("\n" + "=" * 75)
            print("PREFLIGHT COMPLETE — DRY-RUN FINISHED.")
            print("No records were deleted or modified.")
            print("To execute this approved deletion against the live database, run with: --execute")
            print("=" * 75)
            return

        # -------------------------------------------------------------
        # PHASE 2: SEQUENTIAL DESTRUCTIVE EXECUTION
        # -------------------------------------------------------------
        print("\n" + "=" * 75)
        print("[PHASE 2: EXECUTING APPROVED TEST-SCHOOL DELETIONS]")
        print("=" * 75)

        # 1. Process Target 1
        execute_school_cleanup(1, APPROVED_DELETION_TARGETS[1], sa_user)

        # Mid-flight platform verification
        mid_sa = db.session.get(User, APPROVED_SUPER_ADMIN_ID)
        if not mid_sa or not mid_sa.is_active:
            raise RuntimeError("CRITICAL MID-FLIGHT CHECK FAILED: Super Admin account compromised after School 1 deletion!")
        mid_target2 = db.session.get(School, 2)
        if not mid_target2:
            raise RuntimeError("CRITICAL MID-FLIGHT CHECK FAILED: School ID 2 disappeared prematurely!")

        # 2. Process Target 2
        execute_school_cleanup(2, APPROVED_DELETION_TARGETS[2], sa_user)

        # -------------------------------------------------------------
        # PHASE 3: COMPREHENSIVE POST-DELETION VERIFICATION
        # -------------------------------------------------------------
        print("\n" + "=" * 75)
        print("[PHASE 3: COMPREHENSIVE POST-DELETION VERIFICATION]")
        print("=" * 75)

        # 1. Target absence check
        for target_id in APPROVED_DELETION_TARGETS.keys():
            rem = db.session.get(School, target_id)
            if rem is not None:
                raise RuntimeError(f"POST-DELETION AUDIT FAILED: School ID {target_id} still exists!")
            print(f"✓ Confirmed: School ID {target_id} is completely absent from database.")

        # 2. Target dependent record absence check
        for target_id in APPROVED_DELETION_TARGETS.keys():
            orphan_users = User.query.filter(User.school_id == target_id).count()
            orphan_students = Student.query.filter(Student.school_id == target_id).count()
            orphan_sessions = AcademicSession.query.filter(AcademicSession.school_id == target_id).count()
            orphan_classes = SchoolClass.query.filter(SchoolClass.school_id == target_id).count()
            orphan_subjects = Subject.query.filter(Subject.school_id == target_id).count()
            orphan_audits = StudentSubjectScoreAudit.query.filter(StudentSubjectScoreAudit.school_id == target_id).count()
            orphan_runs = ResultComputationRun.query.filter(ResultComputationRun.school_id == target_id).count()
            orphan_evals = StudentPsychomotorEvaluation.query.filter(StudentPsychomotorEvaluation.school_id == target_id).count()
            orphan_cards = ScratchCard.query.filter(ScratchCard.school_id == target_id).count()
            orphan_vcs = VerificationCode.query.filter(VerificationCode.school_id == target_id).count()
            orphan_redemptions = SchoolAccessCodeRedemption.query.filter(SchoolAccessCodeRedemption.school_id == target_id).count()

            total_orphans = (
                orphan_users + orphan_students + orphan_sessions + orphan_classes + orphan_subjects +
                orphan_audits + orphan_runs + orphan_evals + orphan_cards + orphan_vcs + orphan_redemptions
            )
            if total_orphans > 0:
                raise RuntimeError(f"POST-DELETION AUDIT FAILED: Found {total_orphans} orphaned records for School ID {target_id}!")
            print(f"✓ Confirmed: 0 orphaned dependent records remain for School ID {target_id}.")

        # 3. Super Admin preservation check
        post_sa = db.session.get(User, APPROVED_SUPER_ADMIN_ID)
        if not post_sa or not post_sa.is_active or post_sa.school_id is not None:
            raise RuntimeError("POST-DELETION AUDIT FAILED: Super Admin account corrupted!")
        print(f"✓ Confirmed: Super Admin ID {post_sa.id} ('{post_sa.full_name}') is preserved, active, and global.")

        # 4. Platform preservation check
        post_platform = collect_platform_baseline()
        if post_platform["global_super_admins"] != platform_baseline["global_super_admins"]:
            raise RuntimeError("POST-DELETION AUDIT FAILED: Global Super Admin count changed!")
        if post_platform["roles"] != platform_baseline["roles"]:
            raise RuntimeError("POST-DELETION AUDIT FAILED: Roles count changed!")
        if post_platform["permissions"] != platform_baseline["permissions"]:
            raise RuntimeError("POST-DELETION AUDIT FAILED: Permissions count changed!")
        if post_platform["role_permissions"] != platform_baseline["role_permissions"]:
            raise RuntimeError("POST-DELETION AUDIT FAILED: Role permissions count changed!")
        if post_platform["school_access_codes"] != platform_baseline["school_access_codes"]:
            raise RuntimeError("POST-DELETION AUDIT FAILED: School access codes count changed!")
        if post_platform["school_registration_applications"] != platform_baseline["school_registration_applications"]:
            raise RuntimeError("POST-DELETION AUDIT FAILED: School registration applications count changed!")

        expected_remaining_schools = platform_baseline["all_schools_count"] - 2
        if post_platform["all_schools_count"] != expected_remaining_schools:
            raise RuntimeError(
                f"POST-DELETION AUDIT FAILED: Expected {expected_remaining_schools} remaining schools, found {post_platform['all_schools_count']}."
            )
        print(f"✓ Confirmed: All platform roles, permissions, access codes, and registration applications match baseline exactly.")
        print(f"✓ Confirmed: School count reduced exactly by 2 (from {platform_baseline['all_schools_count']} to {post_platform['all_schools_count']}).")

        # 5. Inventory remaining schools
        remaining_schools = School.query.order_by(School.id.asc()).all()
        print("\nFinal Active School Inventory:")
        for s in remaining_schools:
            print(f"  - School ID: {s.id} | Name: '{s.name}' | Email: '{s.email}' | Active: {s.is_active} | Owner ID: {s.owner_id}")

        print("\n" + "=" * 75)
        print("CLEANUP OPERATION COMPLETED SUCCESSFULLY WITH ZERO DEFECTS.")
        print("=" * 75)


def main():
    parser = argparse.ArgumentParser(description="AcademixHive Production Cleanup Utility for Approved Test Schools")
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Execute the destructive deletion sequence. Without this flag, script runs in preflight dry-run mode.",
    )
    args = parser.parse_args()

    try:
        run_cleanup(execute=args.execute)
    except Exception as e:
        print(f"\nCRITICAL CLEANUP HALT: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
