import hashlib
import threading
import unittest
from datetime import date, datetime, timezone
from unittest.mock import patch

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from werkzeug.security import generate_password_hash

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.form_teacher_assignment import FormTeacherAssignment
from app.models.permission import Permission
from app.models.psychomotor_skill import PsychomotorSkill
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_access_code import SchoolAccessCode
from app.models.school_class import SchoolClass
from app.models.student import Student
from app.models.student_enrollment import StudentEnrollment
from app.models.student_psychomotor_evaluation import StudentPsychomotorEvaluation
from app.models.student_term_placement import StudentTermPlacement
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.form_teacher_service import FormTeacherService
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.academic.student_placement_service import StudentPlacementService
from app.services.academic.student_service import StudentService
from app.services.result.psychomotor_skill_service import PsychomotorSkillService
from app.services.result.student_psychomotor_evaluation_service import (
    StudentPsychomotorEvaluationService,
)
from tests.test_schema_isolation_helper import setup_isolated_schema, teardown_isolated_schema


class TestStudentPsychomotorEvaluationServiceHardening(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_psych_eval_svc")

        hashed_password = generate_password_hash("PsychEvalHardening123!")

        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()
        if not all([cls.role_super_admin, cls.role_principal, cls.role_ict_admin, cls.role_teacher]):
            raise RuntimeError("Required system roles are missing.")

        cls.perm_enter = Permission.query.filter_by(name="enter_psychomotor_scores").first()
        if not cls.perm_enter:
            raise RuntimeError("Required permission 'enter_psychomotor_scores' is missing.")

        rp_teacher = RolePermission.query.filter_by(
            role_id=cls.role_teacher.id,
            permission_id=cls.perm_enter.id,
        ).first()
        if not rp_teacher:
            db.session.add(RolePermission(role_id=cls.role_teacher.id, permission_id=cls.perm_enter.id))
            db.session.flush()

        # Super Admin owner
        cls.user_super_admin = User(
            full_name="Svc Super Admin",
            email="superadmin_psyeval_svc@test.com",
            phone="08071110001",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_super_admin)
        db.session.flush()
        db.session.add(
            UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None)
        )

        now = datetime.now(timezone.utc)
        code_a = SchoolAccessCode(
            code_prefix="ACX-PESA",
            code_hash=hashlib.sha256(b"PSYEVAL_SVC_A").hexdigest(),
            issuer_id=cls.user_super_admin.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        code_b = SchoolAccessCode(
            code_prefix="ACX-PESB",
            code_hash=hashlib.sha256(b"PSYEVAL_SVC_B").hexdigest(),
            issuer_id=cls.user_super_admin.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        db.session.add_all([code_a, code_b])
        db.session.flush()

        cls.school_a = School(
            name="Psychomotor Eval Service School A",
            email="school_a_psyeval_svc@test.com",
            phone="08071111111",
            address="10 Service Rd",
            owner_id=cls.user_super_admin.id,
            access_code_id=code_a.id,
            is_active=True,
        )
        cls.school_b = School(
            name="Psychomotor Eval Service School B",
            email="school_b_psyeval_svc@test.com",
            phone="08072222222",
            address="20 Service Rd",
            owner_id=cls.user_super_admin.id,
            access_code_id=code_b.id,
            is_active=True,
        )
        db.session.add_all([cls.school_a, cls.school_b])
        db.session.flush()

        # Users in School A
        cls.user_teacher_a = User(
            full_name="Svc Form Teacher A",
            email="teacher_a_psyeval_svc@test.com",
            phone="08071110002",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_teacher_a2 = User(
            full_name="Svc Other Teacher A",
            email="teacher_a2_psyeval_svc@test.com",
            phone="08071110003",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_principal_a = User(
            full_name="Svc Principal A",
            email="principal_a_psyeval_svc@test.com",
            phone="08071110004",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_ict_a = User(
            full_name="Svc ICT A",
            email="ict_a_psyeval_svc@test.com",
            phone="08071110005",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add_all([
            cls.user_teacher_a,
            cls.user_teacher_a2,
            cls.user_principal_a,
            cls.user_ict_a,
        ])
        db.session.flush()

        db.session.add_all([
            UserRole(user_id=cls.user_teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_teacher_a2.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_ict_a.id, role_id=cls.role_ict_admin.id, school_id=cls.school_a.id),
        ])

        # Academic structure for School A
        cls.session_a = AcademicSession(
            school_id=cls.school_a.id,
            name="2025/2026",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 31),
            is_active=True,
        )
        db.session.add(cls.session_a)
        db.session.flush()

        cls.term_a1 = AcademicTerm(
            academic_session_id=cls.session_a.id,
            name="First Term",
            term_number=1,
            start_date=date(2025, 9, 1),
            end_date=date(2025, 12, 15),
            is_active=True,
        )
        db.session.add(cls.term_a1)
        db.session.flush()

        cls.class_a1 = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            level="SS 1",
            arm="A",
        )
        cls.class_a2 = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            level="SS 1",
            arm="B",
        )
        db.session.add_all([cls.class_a1, cls.class_a2])
        db.session.flush()

        cls.ft_assignment = FormTeacherAssignment(
            teacher_id=cls.user_teacher_a.id,
            school_class_id=cls.class_a1.id,
            academic_term_id=cls.term_a1.id,
            is_active=True,
        )
        db.session.add(cls.ft_assignment)

        cls.skill_1 = PsychomotorSkill(school_id=cls.school_a.id, name="Handwriting", is_active=True)
        cls.skill_2 = PsychomotorSkill(school_id=cls.school_a.id, name="Punctuality", is_active=True)
        db.session.add_all([cls.skill_1, cls.skill_2])
        db.session.flush()

        cls.student_1 = Student(
            school_id=cls.school_a.id,
            registration_number="SVC/001",
            surname="Balogun",
            first_name="Tunde",
            gender="Male",
            date_of_birth=date(2010, 5, 14),
            is_active=True,
        )
        cls.student_2 = Student(
            school_id=cls.school_a.id,
            registration_number="SVC/002",
            surname="Okafor",
            first_name="Ngozi",
            gender="Female",
            date_of_birth=date(2010, 9, 22),
            is_active=True,
        )
        db.session.add_all([cls.student_1, cls.student_2])
        db.session.flush()

        cls.enr_1 = StudentEnrollment(
            student_id=cls.student_1.id,
            academic_session_id=cls.session_a.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        cls.enr_2 = StudentEnrollment(
            student_id=cls.student_2.id,
            academic_session_id=cls.session_a.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        db.session.add_all([cls.enr_1, cls.enr_2])
        db.session.flush()

        cls.place_1 = StudentTermPlacement(
            student_enrollment_id=cls.enr_1.id,
            academic_term_id=cls.term_a1.id,
            school_class_id=cls.class_a1.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        cls.place_2 = StudentTermPlacement(
            student_enrollment_id=cls.enr_2.id,
            academic_term_id=cls.term_a1.id,
            school_class_id=cls.class_a1.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        db.session.add_all([cls.place_1, cls.place_2])
        db.session.commit()

        # Plain integer IDs for safe cross-thread usage (avoids expired ORM attribute lazy-loads across threads)
        cls.super_admin_id = cls.user_super_admin.id
        cls.teacher_a_id = cls.user_teacher_a.id
        cls.principal_a_id = cls.user_principal_a.id
        cls.role_teacher_id = cls.role_teacher.id
        cls.school_a_id = cls.school_a.id
        cls.class_a1_id = cls.class_a1.id
        cls.class_a2_id = cls.class_a2.id
        cls.term_a1_id = cls.term_a1.id
        cls.ft_assignment_id = cls.ft_assignment.id
        cls.skill_1_id = cls.skill_1.id
        cls.skill_2_id = cls.skill_2.id
        cls.student_1_id = cls.student_1.id
        cls.student_2_id = cls.student_2.id
        cls.enr_1_id = cls.enr_1.id
        cls.enr_2_id = cls.enr_2.id
        cls.place_1_id = cls.place_1.id
        cls.place_2_id = cls.place_2.id

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def setUp(self):
        # Clear any aborted transaction and identity map before resetting fixtures
        db.session.rollback()
        db.session.expire_all()
        StudentPsychomotorEvaluation.query.delete(synchronize_session=False)
        StudentTermPlacement.query.filter(
            StudentTermPlacement.id.notin_([self.place_1.id, self.place_2.id])
        ).delete(synchronize_session=False)

        school_a = db.session.get(School, self.school_a.id)
        school_a.is_active = True

        teacher = db.session.get(User, self.user_teacher_a.id)
        teacher.is_active = True
        teacher.school_id = self.school_a.id

        role_exists = UserRole.query.filter_by(
            user_id=self.user_teacher_a.id,
            role_id=self.role_teacher.id,
            school_id=self.school_a.id,
        ).first()
        if not role_exists:
            db.session.add(
                UserRole(
                    user_id=self.user_teacher_a.id,
                    role_id=self.role_teacher.id,
                    school_id=self.school_a.id,
                )
            )

        assignment = db.session.get(FormTeacherAssignment, self.ft_assignment.id)
        assignment.is_active = True

        for sk_id in (self.skill_1.id, self.skill_2.id):
            sk = db.session.get(PsychomotorSkill, sk_id)
            sk.is_active = True

        for st_id in (self.student_1.id, self.student_2.id):
            st = db.session.get(Student, st_id)
            st.is_active = True

        for enr_id in (self.enr_1.id, self.enr_2.id):
            enr = db.session.get(StudentEnrollment, enr_id)
            enr.status = "active"

        pl1 = db.session.get(StudentTermPlacement, self.place_1.id)
        pl1.school_class_id = self.class_a1.id
        pl1.is_current = True
        pl2 = db.session.get(StudentTermPlacement, self.place_2.id)
        pl2.school_class_id = self.class_a1.id
        pl2.is_current = True

        db.session.commit()

    def tearDown(self):
        db.session.rollback()

    def test_01_bool_context_and_parameter_ids_rejected(self):
        """Boolean IDs (including True == 1) and invalid types in params and row payloads raise ValueError."""
        for bad_val in (True, False, 0, -1, "1"):
            with self.assertRaises(ValueError):
                StudentPsychomotorEvaluationService.get_psychomotor_evaluation_sheet(
                    calling_user=bad_val if not isinstance(bad_val, str) else self.user_teacher_a.id,
                    school_id=bad_val if isinstance(bad_val, str) or bad_val is True else self.school_a.id,
                    school_class_id=self.class_a1.id,
                    academic_term_id=self.term_a1.id,
                )

        # Explicitly verify True != school_a.id bypass is closed inside row context fields
        for bad_ctx in (True, False, "1", 0, -2):
            for field_name in ("school_id", "school_class_id", "academic_term_id"):
                row = {
                    "student_id": self.student_1.id,
                    "psychomotor_skill_id": self.skill_1.id,
                    "rating": 3,
                    field_name: bad_ctx,
                }
                with self.assertRaises(ValueError):
                    StudentPsychomotorEvaluationService.bulk_save_psychomotor_evaluations(
                        calling_user=self.user_teacher_a.id,
                        school_id=self.school_a.id,
                        school_class_id=self.class_a1.id,
                        academic_term_id=self.term_a1.id,
                        evaluations=[row],
                    )

    def test_02_inactive_school_rejected_for_sheet_and_save(self):
        """Deactivated school rejects both sheet retrieval and bulk evaluation saves with PermissionError."""
        school_a = db.session.get(School, self.school_a.id)
        school_a.is_active = False
        db.session.commit()

        with self.assertRaises(PermissionError) as sheet_ctx:
            StudentPsychomotorEvaluationService.get_psychomotor_evaluation_sheet(
                calling_user=self.user_teacher_a.id,
                school_id=self.school_a.id,
                school_class_id=self.class_a1.id,
                academic_term_id=self.term_a1.id,
            )
        self.assertIn("deactivated", str(sheet_ctx.exception).lower())

        with self.assertRaises(PermissionError) as save_ctx:
            StudentPsychomotorEvaluationService.bulk_save_psychomotor_evaluations(
                calling_user=self.user_teacher_a.id,
                school_id=self.school_a.id,
                school_class_id=self.class_a1.id,
                academic_term_id=self.term_a1.id,
                evaluations=[{
                    "student_id": self.student_1.id,
                    "psychomotor_skill_id": self.skill_1.id,
                    "rating": 3,
                }],
            )
        self.assertIn("deactivated", str(save_ctx.exception).lower())

    def test_03_inactive_enrollment_and_conflicting_placements_rejected(self):
        """Non-active enrollment and duplicate is_current placements are rejected."""
        enr1 = db.session.get(StudentEnrollment, self.enr_1.id)
        enr1.status = "inactive"
        db.session.commit()

        with self.assertRaises(ValueError) as enr_ctx:
            StudentPsychomotorEvaluationService.bulk_save_psychomotor_evaluations(
                calling_user=self.user_teacher_a.id,
                school_id=self.school_a.id,
                school_class_id=self.class_a1.id,
                academic_term_id=self.term_a1.id,
                evaluations=[{
                    "student_id": self.student_1.id,
                    "psychomotor_skill_id": self.skill_1.id,
                    "rating": 3,
                }],
            )
        self.assertIn("active enrollment", str(enr_ctx.exception).lower())

        enr1.status = "active"
        db.session.commit()

        # Database unique partial index uq_student_term_placement_enrollment_term_current
        # enforces at most one is_current=True placement per (student_enrollment_id, academic_term_id).
        dup_place = StudentTermPlacement(
            student_enrollment_id=self.enr_1.id,
            academic_term_id=self.term_a1.id,
            school_class_id=self.class_a1.id,
            placement_date=date(2025, 9, 2),
            is_current=True,
        )
        db.session.add(dup_place)
        with self.assertRaises(IntegrityError) as db_dup_ctx:
            db.session.commit()
        self.assertIn(
            "uq_student_term_placement_enrollment_term_current",
            str(db_dup_ctx.exception).lower(),
        )
        db.session.rollback()

        current_count = StudentTermPlacement.query.filter_by(
            student_enrollment_id=self.enr_1.id,
            academic_term_id=self.term_a1.id,
            is_current=True,
        ).count()
        self.assertEqual(current_count, 1)

        # Service rejects evaluation when a student has no current placement for the term.
        pl1 = db.session.get(StudentTermPlacement, self.place_1.id)
        pl1.is_current = False
        db.session.commit()
        try:
            with self.assertRaises(ValueError) as pl_ctx:
                StudentPsychomotorEvaluationService.bulk_save_psychomotor_evaluations(
                    calling_user=self.user_teacher_a.id,
                    school_id=self.school_a.id,
                    school_class_id=self.class_a1.id,
                    academic_term_id=self.term_a1.id,
                    evaluations=[{
                        "student_id": self.student_1.id,
                        "psychomotor_skill_id": self.skill_1.id,
                        "rating": 3,
                    }],
                )
            self.assertIn("current term placement", str(pl_ctx.exception).lower())
        finally:
            db.session.rollback()
            pl1 = db.session.get(StudentTermPlacement, self.place_1.id)
            pl1.is_current = True
            db.session.commit()

    def test_04_sheet_releases_shared_locks_cleanly_after_return(self):
        """After get_psychomotor_evaluation_sheet returns, FOR UPDATE NOWAIT succeeds immediately."""
        sheet = StudentPsychomotorEvaluationService.get_psychomotor_evaluation_sheet(
            calling_user=self.user_teacher_a.id,
            school_id=self.school_a.id,
            school_class_id=self.class_a1.id,
            academic_term_id=self.term_a1.id,
        )
        self.assertEqual(len(sheet["students"]), 2)
        self.assertEqual(len(sheet["skills"]), 2)

        lock_acquired = {"ok": False}
        lock_err = []

        def worker_check_nowait():
            with self.app.app_context():
                try:
                    db.session.execute(
                        text("SELECT id FROM school_classes WHERE id = :cid FOR UPDATE NOWAIT"),
                        {"cid": self.class_a1_id},
                    ).fetchone()
                    db.session.execute(
                        text("SELECT id FROM form_teacher_assignments WHERE id = :fid FOR UPDATE NOWAIT"),
                        {"fid": self.ft_assignment_id},
                    ).fetchone()
                    db.session.execute(
                        text("SELECT id FROM students WHERE id = :sid FOR UPDATE NOWAIT"),
                        {"sid": self.student_1_id},
                    ).fetchone()
                    db.session.execute(
                        text("SELECT id FROM psychomotor_skills WHERE id = :skid FOR UPDATE NOWAIT"),
                        {"skid": self.skill_1_id},
                    ).fetchone()
                    db.session.commit()
                    lock_acquired["ok"] = True
                except Exception as exc:
                    db.session.rollback()
                    lock_err.append(exc)
                finally:
                    db.session.remove()

        t = threading.Thread(target=worker_check_nowait)
        t.start()
        t.join(timeout=10)
        self.assertEqual(lock_err, [])
        self.assertTrue(lock_acquired["ok"])

    def test_05_concurrent_teacher_role_revocation_and_assignment_deactivation_under_lock(self):
        """
        While a concurrent transaction holds User / FormTeacherAssignment FOR UPDATE and
        revokes the TEACHER role or assignment before committing, a waiting evaluation
        save revalidates the locked state and rejects the request.
        """
        # Case A: Concurrent TEACHER role deletion while SchoolClass/User lock gate opens after commit
        lock_held = threading.Event()
        save_started = threading.Event()
        errors_a = []

        orig_lock_school = ScoreEntryControlLockService.lock_school_shared

        def pause_before_lock(school_id):
            save_started.set()
            self.assertTrue(lock_held.wait(timeout=5))
            return orig_lock_school(school_id)

        def w_revoke_role():
            with self.app.app_context():
                try:
                    db.session.execute(
                        text("SELECT id FROM users WHERE id = :uid FOR UPDATE"),
                        {"uid": self.teacher_a_id},
                    )
                    lock_held.set()
                    self.assertTrue(save_started.wait(timeout=5))
                    db.session.execute(
                        text(
                            "DELETE FROM user_roles WHERE user_id = :uid AND role_id = :rid AND school_id = :sid"
                        ),
                        {
                            "uid": self.teacher_a_id,
                            "rid": self.role_teacher_id,
                            "sid": self.school_a_id,
                        },
                    )
                    db.session.commit()
                finally:
                    db.session.remove()

        def w_save_a():
            with self.app.app_context():
                try:
                    StudentPsychomotorEvaluationService.bulk_save_psychomotor_evaluations(
                        calling_user=self.teacher_a_id,
                        school_id=self.school_a_id,
                        school_class_id=self.class_a1_id,
                        academic_term_id=self.term_a1_id,
                        evaluations=[{
                            "student_id": self.student_1_id,
                            "psychomotor_skill_id": self.skill_1_id,
                            "rating": 3,
                        }],
                    )
                except Exception as exc:
                    errors_a.append(exc)
                finally:
                    db.session.remove()

        with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=pause_before_lock):
            t_rev = threading.Thread(target=w_revoke_role)
            t_sav = threading.Thread(target=w_save_a)
            t_rev.start()
            t_sav.start()
            t_rev.join(timeout=10)
            t_sav.join(timeout=10)

        self.assertEqual(len(errors_a), 1)
        self.assertIsInstance(errors_a[0], PermissionError)
        self.assertIn("teacher role", str(errors_a[0]).lower())
        self.assertEqual(StudentPsychomotorEvaluation.query.count(), 0)

        # Restore TEACHER role for Case B: concurrent FormTeacherAssignment deactivation
        db.session.add(
            UserRole(user_id=self.user_teacher_a.id, role_id=self.role_teacher.id, school_id=self.school_a.id)
        )
        db.session.commit()

        class_locked = threading.Event()
        save_waiting = threading.Event()
        errors_b = []

        orig_precheck = StudentPsychomotorEvaluationService._precheck_calling_user

        def pause_before_class_lock(calling_user):
            uid = orig_precheck(calling_user)
            save_waiting.set()
            return uid

        def w_deactivate_assignment():
            with self.app.app_context():
                try:
                    db.session.execute(
                        text("SELECT id FROM school_classes WHERE id = :cid FOR UPDATE"),
                        {"cid": self.class_a1_id},
                    )
                    class_locked.set()
                    self.assertTrue(save_waiting.wait(timeout=5))
                    db.session.execute(
                        text("UPDATE form_teacher_assignments SET is_active = false WHERE id = :fid"),
                        {"fid": self.ft_assignment_id},
                    )
                    db.session.commit()
                finally:
                    db.session.remove()

        def w_save_b():
            with self.app.app_context():
                try:
                    self.assertTrue(class_locked.wait(timeout=5))
                    StudentPsychomotorEvaluationService.bulk_save_psychomotor_evaluations(
                        calling_user=self.teacher_a_id,
                        school_id=self.school_a_id,
                        school_class_id=self.class_a1_id,
                        academic_term_id=self.term_a1_id,
                        evaluations=[{
                            "student_id": self.student_1_id,
                            "psychomotor_skill_id": self.skill_1_id,
                            "rating": 4,
                        }],
                    )
                except Exception as exc:
                    errors_b.append(exc)
                finally:
                    db.session.remove()

        with patch.object(
            StudentPsychomotorEvaluationService,
            "_precheck_calling_user",
            side_effect=pause_before_class_lock,
        ):
            t_deact = threading.Thread(target=w_deactivate_assignment)
            t_sav_b = threading.Thread(target=w_save_b)
            t_deact.start()
            t_sav_b.start()
            t_deact.join(timeout=10)
            t_sav_b.join(timeout=10)

        self.assertEqual(len(errors_b), 1)
        self.assertIsInstance(errors_b[0], PermissionError)
        self.assertIn("not the active form teacher", str(errors_b[0]).lower())
        self.assertEqual(StudentPsychomotorEvaluation.query.count(), 0)

    def test_06_concurrent_student_transfer_and_skill_deactivation_rejected_under_lock(self):
        """
        If a student is moved out of class or a skill is deactivated while bulk_save
        waits for SchoolClass / PsychomotorSkill locks, locked revalidation rejects the save.
        """
        # Case A: Concurrent student placement move out of class_a1 -> class_a2
        class_locked = threading.Event()
        errors_move = []

        def w_move_student():
            with self.app.app_context():
                try:
                    db.session.execute(
                        text("SELECT id FROM school_classes WHERE id = :cid FOR UPDATE"),
                        {"cid": self.class_a1_id},
                    )
                    class_locked.set()
                    db.session.execute(
                        text("UPDATE student_term_placements SET school_class_id = :c2 WHERE id = :pid"),
                        {"c2": self.class_a2_id, "pid": self.place_1_id},
                    )
                    db.session.commit()
                finally:
                    db.session.remove()

        def w_save_moved():
            with self.app.app_context():
                try:
                    self.assertTrue(class_locked.wait(timeout=5))
                    StudentPsychomotorEvaluationService.bulk_save_psychomotor_evaluations(
                        calling_user=self.teacher_a_id,
                        school_id=self.school_a_id,
                        school_class_id=self.class_a1_id,
                        academic_term_id=self.term_a1_id,
                        evaluations=[{
                            "student_id": self.student_1_id,
                            "psychomotor_skill_id": self.skill_1_id,
                            "rating": 3,
                        }],
                    )
                except Exception as exc:
                    errors_move.append(exc)
                finally:
                    db.session.remove()

        t1 = threading.Thread(target=w_move_student)
        t2 = threading.Thread(target=w_save_moved)
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)

        self.assertEqual(len(errors_move), 1)
        self.assertIsInstance(errors_move[0], ValueError)
        self.assertIn("does not match the specified school class", str(errors_move[0]).lower())

        # Restore student 1 to class_a1 for Case B: concurrent skill deactivation
        db.session.expire_all()
        pl1 = db.session.get(StudentTermPlacement, self.place_1_id)
        pl1.school_class_id = self.class_a1_id
        db.session.commit()

        skill_locked = threading.Event()
        errors_skill = []

        def w_deactivate_skill():
            with self.app.app_context():
                try:
                    db.session.execute(
                        text("SELECT id FROM psychomotor_skills WHERE id = :skid FOR UPDATE"),
                        {"skid": self.skill_1_id},
                    )
                    skill_locked.set()
                    db.session.execute(
                        text("UPDATE psychomotor_skills SET is_active = false WHERE id = :skid"),
                        {"skid": self.skill_1_id},
                    )
                    db.session.commit()
                finally:
                    db.session.remove()

        def w_save_skill():
            with self.app.app_context():
                try:
                    self.assertTrue(skill_locked.wait(timeout=5))
                    StudentPsychomotorEvaluationService.bulk_save_psychomotor_evaluations(
                        calling_user=self.teacher_a_id,
                        school_id=self.school_a_id,
                        school_class_id=self.class_a1_id,
                        academic_term_id=self.term_a1_id,
                        evaluations=[{
                            "student_id": self.student_1_id,
                            "psychomotor_skill_id": self.skill_1_id,
                            "rating": 2,
                        }],
                    )
                except Exception as exc:
                    errors_skill.append(exc)
                finally:
                    db.session.remove()

        t3 = threading.Thread(target=w_deactivate_skill)
        t4 = threading.Thread(target=w_save_skill)
        t3.start()
        t4.start()
        t3.join(timeout=10)
        t4.join(timeout=10)

        self.assertEqual(len(errors_skill), 1)
        self.assertIsInstance(errors_skill[0], ValueError)
        self.assertIn("is inactive", str(errors_skill[0]).lower())

    def test_07_concurrent_bulk_saves_serialize_without_duplicate_errors_or_lost_updates(self):
        """Concurrent bulk saves for the same class/student/skill serialize cleanly via SchoolClass + evaluation locks."""
        barrier = threading.Barrier(2)
        saved_ratings = []
        errors = []

        def w_save(rating_val):
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    res = StudentPsychomotorEvaluationService.bulk_save_psychomotor_evaluations(
                        calling_user=self.teacher_a_id,
                        school_id=self.school_a_id,
                        school_class_id=self.class_a1_id,
                        academic_term_id=self.term_a1_id,
                        evaluations=[{
                            "student_id": self.student_1_id,
                            "psychomotor_skill_id": self.skill_1_id,
                            "rating": rating_val,
                        }],
                    )
                    saved_ratings.append(res[0].rating)
                except Exception as exc:
                    errors.append(exc)
                finally:
                    db.session.remove()

        t1 = threading.Thread(target=w_save, args=(2,))
        t2 = threading.Thread(target=w_save, args=(4,))
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)

        self.assertEqual(errors, [])
        self.assertEqual(sorted(saved_ratings), [2, 4])

        rows = StudentPsychomotorEvaluation.query.filter_by(
            student_id=self.student_1.id,
            academic_term_id=self.term_a1.id,
            psychomotor_skill_id=self.skill_1.id,
        ).all()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].entered_by, self.user_teacher_a.id)
        self.assertEqual(rows[0].updated_by, self.user_teacher_a.id)
        self.assertIsNotNone(rows[0].updated_at)

    def test_08_integrity_error_constraint_inspection_and_exception_preservation(self):
        """
        - Only SQLSTATE 23505 + uq_student_term_psychomotor_skill translates to duplicate ValueError.
        - Other IntegrityErrors (different constraint or non-23505) roll back and re-raise IntegrityError.
        - Unexpected exceptions roll back and re-raise unchanged.
        """
        class DupDiag:
            sqlstate = "23505"
            constraint_name = "uq_student_term_psychomotor_skill"

        class DupOrig:
            sqlstate = "23505"
            diag = DupDiag()

        with patch.object(db.session, "commit", side_effect=IntegrityError("INSERT", {}, DupOrig())):
            with self.assertRaises(ValueError) as dup_ctx:
                StudentPsychomotorEvaluationService.bulk_save_psychomotor_evaluations(
                    calling_user=self.user_teacher_a.id,
                    school_id=self.school_a.id,
                    school_class_id=self.class_a1.id,
                    academic_term_id=self.term_a1.id,
                    evaluations=[{
                        "student_id": self.student_1.id,
                        "psychomotor_skill_id": self.skill_1.id,
                        "rating": 3,
                    }],
                )
            self.assertIn("duplicate psychomotor evaluation already exists", str(dup_ctx.exception).lower())
        self.assertEqual(StudentPsychomotorEvaluation.query.count(), 0)

        # Even if message string mentions the constraint name, non-matching constraint/sqlstate must propagate IntegrityError
        class WrongConstraintDiag:
            sqlstate = "23505"
            constraint_name = "some_other_constraint"

        class WrongConstraintOrig:
            sqlstate = "23505"
            diag = WrongConstraintDiag()

            def __str__(self):
                return "uq_student_term_psychomotor_skill"

        with patch.object(
            db.session, "commit", side_effect=IntegrityError("INSERT", {}, WrongConstraintOrig())
        ):
            with self.assertRaises(IntegrityError):
                StudentPsychomotorEvaluationService.bulk_save_psychomotor_evaluations(
                    calling_user=self.user_teacher_a.id,
                    school_id=self.school_a.id,
                    school_class_id=self.class_a1.id,
                    academic_term_id=self.term_a1.id,
                    evaluations=[{
                        "student_id": self.student_1.id,
                        "psychomotor_skill_id": self.skill_1.id,
                        "rating": 3,
                    }],
                )
        self.assertEqual(StudentPsychomotorEvaluation.query.count(), 0)

        with patch.object(db.session, "commit", side_effect=RuntimeError("unexpected db failure")):
            with self.assertRaises(RuntimeError):
                StudentPsychomotorEvaluationService.bulk_save_psychomotor_evaluations(
                    calling_user=self.user_teacher_a.id,
                    school_id=self.school_a.id,
                    school_class_id=self.class_a1.id,
                    academic_term_id=self.term_a1.id,
                    evaluations=[{
                        "student_id": self.student_1.id,
                        "psychomotor_skill_id": self.skill_1.id,
                        "rating": 3,
                    }],
                )
        self.assertEqual(StudentPsychomotorEvaluation.query.count(), 0)

    def test_09_cross_service_concurrency_deadlock_freedom(self):
        """
        Concurrent sheet reads, bulk evaluation saves, FormTeacherService updates,
        PsychomotorSkillService updates, and StudentService form-teacher profile edits
        complete with zero deadlocks.
        """
        barrier = threading.Barrier(4)
        thread_errors = []

        def w_sheet():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    StudentPsychomotorEvaluationService.get_psychomotor_evaluation_sheet(
                        calling_user=self.teacher_a_id,
                        school_id=self.school_a_id,
                        school_class_id=self.class_a1_id,
                        academic_term_id=self.term_a1_id,
                    )
                except Exception as exc:
                    thread_errors.append(("sheet", exc))
                finally:
                    db.session.remove()

        def w_save():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    StudentPsychomotorEvaluationService.bulk_save_psychomotor_evaluations(
                        calling_user=self.teacher_a_id,
                        school_id=self.school_a_id,
                        school_class_id=self.class_a1_id,
                        academic_term_id=self.term_a1_id,
                        evaluations=[{
                            "student_id": self.student_1_id,
                            "psychomotor_skill_id": self.skill_1_id,
                            "rating": 4,
                        }],
                    )
                except Exception as exc:
                    thread_errors.append(("save", exc))
                finally:
                    db.session.remove()

        def w_student_update():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    StudentService.update_student(
                        calling_user=self.teacher_a_id,
                        student_id=self.student_1_id,
                        other_name="Ayo",
                    )
                except Exception as exc:
                    thread_errors.append(("student_update", exc))
                finally:
                    db.session.remove()

        def w_skill_update():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    PsychomotorSkillService.update_psychomotor_skill(
                        calling_user=self.super_admin_id,
                        skill_id=self.skill_2_id,
                        name="Punctuality & Attendance",
                    )
                except Exception as exc:
                    thread_errors.append(("skill_update", exc))
                finally:
                    db.session.remove()

        threads = [
            threading.Thread(target=w_sheet),
            threading.Thread(target=w_save),
            threading.Thread(target=w_student_update),
            threading.Thread(target=w_skill_update),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)

        self.assertEqual(thread_errors, [])
        eval_rec = StudentPsychomotorEvaluation.query.filter_by(
            student_id=self.student_1.id,
            academic_term_id=self.term_a1.id,
            psychomotor_skill_id=self.skill_1.id,
        ).first()
        self.assertIsNotNone(eval_rec)
        self.assertEqual(eval_rec.rating, 4)

    def test_10_read_sheet_precheck_failure_triggers_rollback(self):
        """Precheck and parameter failures inside get_psychomotor_evaluation_sheet trigger db.session.rollback."""
        # Seed a pending uncommitted change in db.session before calling get_psychomotor_evaluation_sheet
        dirty_eval = StudentPsychomotorEvaluation(
            school_id=self.school_a_id,
            student_id=self.student_1_id,
            academic_term_id=self.term_a1_id,
            school_class_id=self.class_a1_id,
            psychomotor_skill_id=self.skill_1_id,
            rating=1,
            entered_by=self.teacher_a_id,
        )
        db.session.add(dirty_eval)
        db.session.flush()
        self.assertEqual(StudentPsychomotorEvaluation.query.count(), 1)

        with patch.object(db.session, "rollback", wraps=db.session.rollback) as rollback_spy:
            with self.assertRaises(PermissionError):
                StudentPsychomotorEvaluationService.get_psychomotor_evaluation_sheet(
                    calling_user=self.super_admin_id,
                    school_id=self.school_a_id,
                    school_class_id=self.class_a1_id,
                    academic_term_id=self.term_a1_id,
                )
            self.assertEqual(rollback_spy.call_count, 1)

        # Uncommitted state from before the failed call must have been rolled back
        self.assertEqual(StudentPsychomotorEvaluation.query.count(), 0)

        with patch.object(db.session, "rollback", wraps=db.session.rollback) as rollback_spy:
            with self.assertRaises(ValueError):
                StudentPsychomotorEvaluationService.get_psychomotor_evaluation_sheet(
                    calling_user=self.teacher_a_id,
                    school_id=0,
                    school_class_id=self.class_a1_id,
                    academic_term_id=self.term_a1_id,
                )
            self.assertEqual(rollback_spy.call_count, 1)

    def test_11_read_sheet_rejects_duplicate_active_enrollments_and_excludes_unplaced_students(self):
        """
        Read-sheet rejects multiple active StudentEnrollment rows for the same student/session,
        while still excluding students without a current term placement when enrollment is valid.
        """
        # 1. Verify valid sheet excludes student without a current term placement
        pl2 = db.session.get(StudentTermPlacement, self.place_2_id)
        pl2.is_current = False
        db.session.commit()

        sheet = StudentPsychomotorEvaluationService.get_psychomotor_evaluation_sheet(
            calling_user=self.teacher_a_id,
            school_id=self.school_a_id,
            school_class_id=self.class_a1_id,
            academic_term_id=self.term_a1_id,
        )
        self.assertEqual([row["student"].id for row in sheet["students"]], [self.student_1_id])

        # 2. Simulate two active StudentEnrollment rows returned for student_1 in the same session
        from sqlalchemy.orm import Query as SAQuery

        orig_all = SAQuery.all

        def injected_dup_enrollments(self_query):
            rows = orig_all(self_query)
            if (
                len(rows) == 1
                and isinstance(rows[0], StudentEnrollment)
                and rows[0].student_id == self.student_1_id
            ):
                dup = StudentEnrollment(
                    student_id=self.student_1_id,
                    academic_session_id=rows[0].academic_session_id,
                    enrollment_date=rows[0].enrollment_date,
                    status=StudentPsychomotorEvaluationService.ACTIVE_ENROLLMENT_STATUS,
                )
                return [rows[0], dup]
            return rows

        with (
            patch.object(SAQuery, "all", autospec=True, side_effect=injected_dup_enrollments),
            patch.object(db.session, "rollback", wraps=db.session.rollback) as rollback_spy,
        ):
            with self.assertRaises(ValueError) as ctx:
                StudentPsychomotorEvaluationService.get_psychomotor_evaluation_sheet(
                    calling_user=self.teacher_a_id,
                    school_id=self.school_a_id,
                    school_class_id=self.class_a1_id,
                    academic_term_id=self.term_a1_id,
                )
            self.assertIn("conflicting active enrollments", str(ctx.exception).lower())
            self.assertEqual(rollback_spy.call_count, 1)

    def test_12_conflicting_form_teacher_assignments_rejected_for_sheet_and_save(self):
        """
        Conflicting FormTeacherAssignment rows under lock are explicitly rejected rather than
        silently accepting .first(), while valid single assignment succeeds for sheet and bulk save.
        """
        from sqlalchemy.orm import Query as SAQuery

        orig_all = SAQuery.all

        def injected_conflicting_assignments(self_query):
            rows = orig_all(self_query)
            if (
                len(rows) == 1
                and isinstance(rows[0], FormTeacherAssignment)
                and rows[0].id == self.ft_assignment_id
            ):
                dup_ft = FormTeacherAssignment(
                    teacher_id=rows[0].teacher_id,
                    school_class_id=rows[0].school_class_id,
                    academic_term_id=rows[0].academic_term_id,
                    is_active=True,
                )
                return [rows[0], dup_ft]
            return rows

        with (
            patch.object(SAQuery, "all", autospec=True, side_effect=injected_conflicting_assignments),
            patch.object(db.session, "rollback", wraps=db.session.rollback) as rollback_spy,
        ):
            with self.assertRaises(ValueError) as sheet_ctx:
                StudentPsychomotorEvaluationService.get_psychomotor_evaluation_sheet(
                    calling_user=self.teacher_a_id,
                    school_id=self.school_a_id,
                    school_class_id=self.class_a1_id,
                    academic_term_id=self.term_a1_id,
                )
            self.assertIn("conflicting form teacher assignments", str(sheet_ctx.exception).lower())

            with self.assertRaises(ValueError) as save_ctx:
                StudentPsychomotorEvaluationService.bulk_save_psychomotor_evaluations(
                    calling_user=self.teacher_a_id,
                    school_id=self.school_a_id,
                    school_class_id=self.class_a1_id,
                    academic_term_id=self.term_a1_id,
                    evaluations=[{
                        "student_id": self.student_1_id,
                        "psychomotor_skill_id": self.skill_1_id,
                        "rating": 3,
                    }],
                )
            self.assertIn("conflicting form teacher assignments", str(save_ctx.exception).lower())
            self.assertEqual(rollback_spy.call_count, 2)

        # Valid single assignment continues to allow bulk save and sheet read
        saved = StudentPsychomotorEvaluationService.bulk_save_psychomotor_evaluations(
            calling_user=self.teacher_a_id,
            school_id=self.school_a_id,
            school_class_id=self.class_a1_id,
            academic_term_id=self.term_a1_id,
            evaluations=[{
                "student_id": self.student_1_id,
                "psychomotor_skill_id": self.skill_1_id,
                "rating": 4,
            }],
        )
        self.assertEqual(len(saved), 1)
        self.assertEqual(saved[0].rating, 4)

        sheet = StudentPsychomotorEvaluationService.get_psychomotor_evaluation_sheet(
            calling_user=self.teacher_a_id,
            school_id=self.school_a_id,
            school_class_id=self.class_a1_id,
            academic_term_id=self.term_a1_id,
        )
        self.assertEqual(len(sheet["students"]), 2)
        s1_row = next(r for r in sheet["students"] if r["student"].id == self.student_1_id)
        sk1_eval = next(e for e in s1_row["evaluations"] if e["psychomotor_skill_id"] == self.skill_1_id)
        self.assertEqual(sk1_eval["rating"], 4)


if __name__ == "__main__":
    unittest.main()
