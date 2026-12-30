import hashlib
import threading
import unittest
from datetime import date, datetime, timezone
from unittest.mock import patch

from werkzeug.security import generate_password_hash

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.permission import Permission
from app.models.result_computation_run import ResultComputationRun
from app.models.result_grading_band import ResultGradingBand
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_access_code import SchoolAccessCode
from app.models.school_class import SchoolClass
from app.models.scratch_card import ScratchCard
from app.models.student import Student
from app.models.student_enrollment import StudentEnrollment
from app.models.student_subject_result import StudentSubjectResult
from app.models.student_subject_score import StudentSubjectScore
from app.models.student_subject_score_audit import StudentSubjectScoreAudit
from app.models.student_term_placement import StudentTermPlacement
from app.models.student_term_result import StudentTermResult
from app.models.subject import Subject
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.class_subject_offering_service import ClassSubjectOfferingService
from app.services.academic.school_service import SchoolService
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.academic.session_service import AcademicSessionService
from app.services.academic.student_placement_service import StudentPlacementService
from app.services.academic.student_subject_score_service import StudentSubjectScoreService
from app.services.academic.term_service import AcademicTermService
from app.services.result.result_computation_service import ResultComputationService
from app.services.result.scratch_card_service import ScratchCardService
from tests.test_schema_isolation_helper import (
    setup_isolated_schema,
    teardown_isolated_schema,
)


class TestStudentPlacementService(unittest.TestCase):
    """
    PostgreSQL-backed regression and concurrency test suite for StudentPlacementService.
    Covers:
    - Same-term transfer, score-deletion confirmation, and atomic score removal
    - Different-term transfer (preserving historical placement/scores, rejecting duplicate current placement)
    - Different-session transfer (enrollment reuse vs auto-creation)
    - Stale ORM identity-map protection on classes, sessions, terms, schools, and computation runs
    - Concurrent term/session changes and opposite-direction / same-destination transfer races
    - Authorization, inactive school enforcement, and deactivation race protection
    """

    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_sps")

        hashed_pw = generate_password_hash("SecurePlacementPass123!")

        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()
        if not all([cls.role_super_admin, cls.role_principal, cls.role_teacher]):
            raise RuntimeError("Required system roles are missing from test schema.")

        for perm_name in ("move_students", "manage_academic_sessions", "manage_classes"):
            perm = Permission.query.filter_by(name=perm_name).first()
            if not perm:
                raise RuntimeError(f"Required permission '{perm_name}' is missing.")
            if not RolePermission.query.filter_by(
                role_id=cls.role_super_admin.id, permission_id=perm.id
            ).first():
                db.session.add(RolePermission(role_id=cls.role_super_admin.id, permission_id=perm.id))
        db.session.flush()

        cls.sa_a = User(
            full_name="SPS Super Admin Alpha",
            email="sa_alpha_sps@test.com",
            phone="08031000001",
            school_id=None,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.sa_b = User(
            full_name="SPS Super Admin Beta",
            email="sa_beta_sps@test.com",
            phone="08031000002",
            school_id=None,
            password_hash=hashed_pw,
            is_active=True,
        )
        db.session.add_all([cls.sa_a, cls.sa_b])
        db.session.flush()
        db.session.add_all(
            [
                UserRole(user_id=cls.sa_a.id, role_id=cls.role_super_admin.id, school_id=None),
                UserRole(user_id=cls.sa_b.id, role_id=cls.role_super_admin.id, school_id=None),
            ]
        )

        now = datetime.now(timezone.utc)
        code_a = SchoolAccessCode(
            code_prefix="ACX-SPSA",
            code_hash=hashlib.sha256(b"SPS_SCHOOL_A_CODE").hexdigest(),
            issuer_id=cls.sa_a.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        code_b = SchoolAccessCode(
            code_prefix="ACX-SPSB",
            code_hash=hashlib.sha256(b"SPS_SCHOOL_B_CODE").hexdigest(),
            issuer_id=cls.sa_b.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        db.session.add_all([code_a, code_b])
        db.session.flush()

        cls.school_a = School(
            name="SPS School Alpha",
            email="school_a_sps@test.com",
            phone="08032000001",
            address="10 Alpha Ave",
            owner_id=cls.sa_a.id,
            access_code_id=code_a.id,
            is_active=True,
        )
        cls.school_b = School(
            name="SPS School Beta",
            email="school_b_sps@test.com",
            phone="08032000002",
            address="20 Beta Ave",
            owner_id=cls.sa_b.id,
            access_code_id=code_b.id,
            is_active=True,
        )
        db.session.add_all([cls.school_a, cls.school_b])
        db.session.flush()

        cls.principal_a = User(
            full_name="SPS Principal Alpha",
            email="principal_a_sps@test.com",
            phone="08033000001",
            school_id=cls.school_a.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.principal_b = User(
            full_name="SPS Principal Beta",
            email="principal_b_sps@test.com",
            phone="08033000002",
            school_id=cls.school_b.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.teacher_a = User(
            full_name="SPS Teacher Alpha",
            email="teacher_a_sps@test.com",
            phone="08033000003",
            school_id=cls.school_a.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        db.session.add_all([cls.principal_a, cls.principal_b, cls.teacher_a])
        db.session.flush()
        db.session.add_all(
            [
                UserRole(user_id=cls.principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id),
                UserRole(user_id=cls.principal_b.id, role_id=cls.role_principal.id, school_id=cls.school_b.id),
                UserRole(user_id=cls.teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id),
            ]
        )

        # Sessions & Terms for School A
        cls.sess_1 = AcademicSession(
            school_id=cls.school_a.id,
            name="2025/2026 SPS Session 1",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 31),
            is_active=True,
        )
        cls.sess_2 = AcademicSession(
            school_id=cls.school_a.id,
            name="2026/2027 SPS Session 2",
            start_date=date(2026, 9, 1),
            end_date=date(2027, 7, 31),
            is_active=False,
        )
        cls.sess_b = AcademicSession(
            school_id=cls.school_b.id,
            name="2025/2026 SPS Session B",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 31),
            is_active=True,
        )
        db.session.add_all([cls.sess_1, cls.sess_2, cls.sess_b])
        db.session.flush()

        cls.term_1_1 = AcademicTerm(
            academic_session_id=cls.sess_1.id,
            name="First Term",
            term_number=1,
            start_date=date(2025, 9, 1),
            end_date=date(2025, 12, 15),
            is_active=True,
        )
        cls.term_1_2 = AcademicTerm(
            academic_session_id=cls.sess_1.id,
            name="Second Term",
            term_number=2,
            start_date=date(2026, 1, 10),
            end_date=date(2026, 4, 15),
            is_active=False,
        )
        cls.term_2_1 = AcademicTerm(
            academic_session_id=cls.sess_2.id,
            name="First Term",
            term_number=1,
            start_date=date(2026, 9, 1),
            end_date=date(2026, 12, 15),
            is_active=False,
        )
        db.session.add_all([cls.term_1_1, cls.term_1_2, cls.term_2_1])
        db.session.flush()

        cls.class_1a = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.sess_1.id,
            level="JS 1",
            arm="A",
        )
        cls.class_1b = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.sess_1.id,
            level="JS 1",
            arm="B",
        )
        cls.class_2a = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.sess_2.id,
            level="JS 2",
            arm="A",
        )
        cls.class_b = SchoolClass(
            school_id=cls.school_b.id,
            academic_session_id=cls.sess_b.id,
            level="JS 1",
            arm="Beta",
        )
        db.session.add_all([cls.class_1a, cls.class_1b, cls.class_2a, cls.class_b])
        db.session.flush()

        cls.subject_math = Subject(
            school_id=cls.school_a.id, name="Mathematics", code="MTH-SPS", is_active=True
        )
        db.session.add(cls.subject_math)
        db.session.flush()

        cls.offering_1a = ClassSubjectOffering(
            school_class_id=cls.class_1a.id,
            subject_id=cls.subject_math.id,
            academic_term_id=cls.term_1_1.id,
            display_order=1,
            is_active=True,
        )
        db.session.add(cls.offering_1a)
        db.session.flush()

        cls.student_1 = Student(
            school_id=cls.school_a.id,
            registration_number="REG/SPS/001",
            surname="Okafor",
            first_name="Chidi",
            gender="Male",
            date_of_birth=date(2012, 3, 1),
            is_active=True,
        )
        cls.student_2 = Student(
            school_id=cls.school_a.id,
            registration_number="REG/SPS/002",
            surname="Danladi",
            first_name="Zainab",
            gender="Female",
            date_of_birth=date(2012, 5, 1),
            is_active=True,
        )
        db.session.add_all([cls.student_1, cls.student_2])
        db.session.commit()

        cls.sa_a_id = cls.sa_a.id
        cls.sa_b_id = cls.sa_b.id
        cls.school_a_id = cls.school_a.id
        cls.school_b_id = cls.school_b.id
        cls.principal_a_id = cls.principal_a.id
        cls.principal_b_id = cls.principal_b.id
        cls.teacher_a_id = cls.teacher_a.id
        cls.sess_1_id = cls.sess_1.id
        cls.sess_2_id = cls.sess_2.id
        cls.sess_b_id = cls.sess_b.id
        cls.term_1_1_id = cls.term_1_1.id
        cls.term_1_2_id = cls.term_1_2.id
        cls.term_2_1_id = cls.term_2_1.id
        cls.class_1a_id = cls.class_1a.id
        cls.class_1b_id = cls.class_1b.id
        cls.class_2a_id = cls.class_2a.id
        cls.class_b_id = cls.class_b.id
        cls.offering_1a_id = cls.offering_1a.id
        cls.student_1_id = cls.student_1.id
        cls.student_2_id = cls.student_2.id

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def tearDown(self):
        db.session.rollback()
        try:
            db.session.query(ScratchCard).delete(synchronize_session=False)
            db.session.query(StudentSubjectScore).delete(synchronize_session=False)
            db.session.query(ResultComputationRun).delete(synchronize_session=False)
            db.session.query(StudentTermPlacement).delete(synchronize_session=False)
            db.session.query(StudentEnrollment).delete(synchronize_session=False)
            # Restore original session/class links if a stale-record test mutated them
            c1a = db.session.get(SchoolClass, self.class_1a_id)
            c1b = db.session.get(SchoolClass, self.class_1b_id)
            c2a = db.session.get(SchoolClass, self.class_2a_id)
            if c1a:
                c1a.academic_session_id = self.sess_1_id
                c1a.school_id = self.school_a_id
            if c1b:
                c1b.academic_session_id = self.sess_1_id
                c1b.school_id = self.school_a_id
            if c2a:
                c2a.academic_session_id = self.sess_2_id
                c2a.school_id = self.school_a_id
            school_a = db.session.get(School, self.school_a_id)
            if school_a and not school_a.is_active:
                school_a.is_active = True
            db.session.commit()
        except Exception:
            db.session.rollback()

    def _seed_placement(self, student_id, session_id, term_id, class_id, with_score=False):
        enr = StudentEnrollment.query.filter_by(
            student_id=student_id, academic_session_id=session_id
        ).first()
        if not enr:
            enr = StudentEnrollment(
                student_id=student_id,
                academic_session_id=session_id,
                enrollment_date=date(2025, 9, 1),
                status="active",
            )
            db.session.add(enr)
            db.session.flush()
        pl = StudentTermPlacement(
            student_enrollment_id=enr.id,
            academic_term_id=term_id,
            school_class_id=class_id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        db.session.add(pl)
        db.session.flush()
        if with_score:
            sc = StudentSubjectScore(
                student_id=student_id,
                class_subject_offering_id=self.offering_1a_id,
                ca_score=25,
                exam_score=50,
                entered_by=self.teacher_a_id,
            )
            db.session.add(sc)
        db.session.commit()
        return enr.id, pl.id

    # =========================================================================
    # 1. Core Transfer Modes & Score-Deletion Confirmation
    # =========================================================================

    def test_01_same_term_transfer_requires_score_deletion_confirmation_and_updates_placements(self):
        """
        Same-term transfer:
        - Rejects when raw scores exist and confirm_score_deletion is None or False (preserving score & placement).
        - Succeeds with confirm_score_deletion=True: marks source is_current=False, creates new current
          destination placement, and deletes current-term raw scores atomically.
        """
        _, src_pl_id = self._seed_placement(
            self.student_1_id, self.sess_1_id, self.term_1_1_id, self.class_1a_id, with_score=True
        )

        # Rejected without explicit True confirmation
        for confirm_val in (None, False):
            with self.assertRaises(ValueError) as ctx:
                StudentPlacementService.bulk_transfer_students(
                    calling_user=self.principal_a_id,
                    source_academic_session_id=self.sess_1_id,
                    source_academic_term_id=self.term_1_1_id,
                    source_school_class_id=self.class_1a_id,
                    destination_academic_session_id=self.sess_1_id,
                    destination_academic_term_id=self.term_1_1_id,
                    destination_school_class_id=self.class_1b_id,
                    student_ids=[self.student_1_id],
                    confirm_score_deletion=confirm_val,
                )
            self.assertIn("confirm_score_deletion=True", str(ctx.exception))

        db.session.expire_all()
        self.assertTrue(db.session.get(StudentTermPlacement, src_pl_id).is_current)
        self.assertEqual(StudentSubjectScore.query.filter_by(student_id=self.student_1_id).count(), 1)

        # Succeeds with confirm_score_deletion=True
        result = StudentPlacementService.bulk_transfer_students(
            calling_user=self.principal_a_id,
            source_academic_session_id=self.sess_1_id,
            source_academic_term_id=self.term_1_1_id,
            source_school_class_id=self.class_1a_id,
            destination_academic_session_id=self.sess_1_id,
            destination_academic_term_id=self.term_1_1_id,
            destination_school_class_id=self.class_1b_id,
            student_ids=[self.student_1_id],
            confirm_score_deletion=True,
        )
        self.assertEqual(result["students_processed"], 1)
        dest_pl_id = result["affected_students"][0]["destination_placement_id"]

        db.session.expire_all()
        self.assertFalse(db.session.get(StudentTermPlacement, src_pl_id).is_current)
        dest_pl = db.session.get(StudentTermPlacement, dest_pl_id)
        self.assertTrue(dest_pl.is_current)
        self.assertEqual(dest_pl.school_class_id, self.class_1b_id)
        self.assertEqual(StudentSubjectScore.query.filter_by(student_id=self.student_1_id).count(), 0)

    def test_02_different_term_and_different_session_transfers_preserve_history_and_reject_duplicate(self):
        """
        - Different-term transfer preserves source placement (is_current=True) and scores,
          reuses source enrollment, and rejects duplicate current destination placement.
        - Different-session transfer creates destination enrollment if absent or reuses existing enrollment.
        """
        src_enr_id, src_pl_id = self._seed_placement(
            self.student_1_id, self.sess_1_id, self.term_1_1_id, self.class_1a_id, with_score=True
        )
        # Also pre-create enrollment in sess_2 for student_2 to verify reuse
        pre_enr_s2 = StudentEnrollment(
            student_id=self.student_2_id,
            academic_session_id=self.sess_2_id,
            enrollment_date=date(2026, 9, 1),
            status="active",
        )
        db.session.add(pre_enr_s2)
        db.session.commit()
        pre_enr_s2_id = pre_enr_s2.id
        self._seed_placement(
            self.student_2_id, self.sess_1_id, self.term_1_1_id, self.class_1a_id, with_score=False
        )

        # 1. Different-term transfer (same session 1 -> term 2)
        res_term = StudentPlacementService.bulk_transfer_students(
            calling_user=self.principal_a_id,
            source_academic_session_id=self.sess_1_id,
            source_academic_term_id=self.term_1_1_id,
            source_school_class_id=self.class_1a_id,
            destination_academic_session_id=self.sess_1_id,
            destination_academic_term_id=self.term_1_2_id,
            destination_school_class_id=self.class_1b_id,
            student_ids=[self.student_1_id],
        )
        self.assertEqual(res_term["affected_students"][0]["destination_enrollment_id"], src_enr_id)
        db.session.expire_all()
        self.assertTrue(db.session.get(StudentTermPlacement, src_pl_id).is_current)
        self.assertEqual(StudentSubjectScore.query.filter_by(student_id=self.student_1_id).count(), 1)

        # Duplicate transfer into same destination term rejected
        with self.assertRaises(ValueError) as ctx_dup:
            StudentPlacementService.bulk_transfer_students(
                calling_user=self.principal_a_id,
                source_academic_session_id=self.sess_1_id,
                source_academic_term_id=self.term_1_1_id,
                source_school_class_id=self.class_1a_id,
                destination_academic_session_id=self.sess_1_id,
                destination_academic_term_id=self.term_1_2_id,
                destination_school_class_id=self.class_1b_id,
                student_ids=[self.student_1_id],
            )
        self.assertIn("already placed in the destination school class", str(ctx_dup.exception))

        # 2. Different-session transfer for both student_1 (creates enrollment) and student_2 (reuses pre_enr_s2)
        res_sess = StudentPlacementService.bulk_transfer_students(
            calling_user=self.principal_a_id,
            source_academic_session_id=self.sess_1_id,
            source_academic_term_id=self.term_1_1_id,
            source_school_class_id=self.class_1a_id,
            destination_academic_session_id=self.sess_2_id,
            destination_academic_term_id=self.term_2_1_id,
            destination_school_class_id=self.class_2a_id,
            student_ids=[self.student_1_id, self.student_2_id],
        )
        by_student = {item["student_id"]: item for item in res_sess["affected_students"]}
        self.assertEqual(by_student[self.student_2_id]["destination_enrollment_id"], pre_enr_s2_id)
        self.assertNotEqual(by_student[self.student_1_id]["destination_enrollment_id"], src_enr_id)
        self.assertEqual(StudentSubjectScore.query.filter_by(student_id=self.student_1_id).count(), 1)

    # =========================================================================
    # 2. Stale Record Refresh & Concurrent Class / Session / Term / School Races
    # =========================================================================

    def test_03_stale_identity_map_and_interleaved_class_session_term_school_mutations(self):
        """
        Verify populate_existing() refresh and post-lock revalidation reject stale or
        interleaved changes to School (deactivation), AcademicTerm (deletion), and SchoolClass
        (reassignment to another session) committed between pre-read and lock acquisition.
        """
        self._seed_placement(
            self.student_1_id, self.sess_1_id, self.term_1_1_id, self.class_1a_id, with_score=False
        )

        # Create disposable session/term/class for concurrent deletion/reassignment tests
        disp_sess = AcademicSession(
            school_id=self.school_a_id,
            name="2028/2029 Disposable",
            start_date=date(2028, 9, 1),
            end_date=date(2029, 7, 31),
            is_active=False,
        )
        db.session.add(disp_sess)
        db.session.flush()
        disp_term = AcademicTerm(
            academic_session_id=disp_sess.id,
            name="First Term",
            term_number=1,
            start_date=date(2028, 9, 1),
            end_date=date(2028, 12, 15),
            is_active=False,
        )
        db.session.add(disp_term)
        db.session.flush()
        disp_class = SchoolClass(
            school_id=self.school_a_id,
            academic_session_id=disp_sess.id,
            level="JS 3",
            arm="Disp",
        )
        db.session.add(disp_class)
        db.session.commit()
        disp_sess_id, disp_term_id, disp_class_id = disp_sess.id, disp_term.id, disp_class.id

        try:
            # Case A: School deactivation commits between resolve_resource_school and lock_school_shared
            entered_lock = threading.Event()
            proceed = threading.Event()
            orig_lock_shared = ScoreEntryControlLockService.lock_school_shared
            flag_a = {"once": False}

            def hook_school_deact(school_id):
                if not flag_a["once"]:
                    flag_a["once"] = True
                    entered_lock.set()
                    self.assertTrue(proceed.wait(timeout=5))
                return orig_lock_shared(school_id)

            errs_a = []
            with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_school_deact):
                def w_op():
                    with self.app.app_context():
                        try:
                            StudentPlacementService.bulk_transfer_students(
                                self.principal_a_id,
                                self.sess_1_id,
                                self.term_1_1_id,
                                self.class_1a_id,
                                disp_sess_id,
                                disp_term_id,
                                disp_class_id,
                                [self.student_1_id],
                            )
                        except Exception as exc:
                            errs_a.append(exc)

                def w_deact():
                    with self.app.app_context():
                        self.assertTrue(entered_lock.wait(timeout=5))
                        SchoolService.deactivate_school(self.sa_a_id, self.school_a_id)
                        proceed.set()

                t1 = threading.Thread(target=w_op)
                t2 = threading.Thread(target=w_deact)
                t1.start()
                t2.start()
                t1.join(timeout=10)
                t2.join(timeout=10)

            self.assertEqual(len(errs_a), 1)
            self.assertIsInstance(errs_a[0], PermissionError)
            self.assertIn("School is deactivated", str(errs_a[0]))

            SchoolService.reactivate_school(self.sa_a_id, self.school_a_id)

            # Case B: Destination SchoolClass reassigned to another session concurrently (stale cache defense)
            entered_lock.clear()
            proceed.clear()
            flag_b = {"once": False}

            def hook_class_mismatch(school_id):
                if not flag_b["once"]:
                    flag_b["once"] = True
                    entered_lock.set()
                    self.assertTrue(proceed.wait(timeout=5))
                return orig_lock_shared(school_id)

            errs_b = []
            with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_class_mismatch):
                def w_op_b():
                    with self.app.app_context():
                        # Prime stale identity map in worker session before concurrent update
                        _ = db.session.get(SchoolClass, disp_class_id)
                        try:
                            StudentPlacementService.bulk_transfer_students(
                                self.principal_a_id,
                                self.sess_1_id,
                                self.term_1_1_id,
                                self.class_1a_id,
                                disp_sess_id,
                                disp_term_id,
                                disp_class_id,
                                [self.student_1_id],
                            )
                        except Exception as exc:
                            errs_b.append(exc)

                def w_mutate_class():
                    with self.app.app_context():
                        self.assertTrue(entered_lock.wait(timeout=5))
                        c = db.session.get(SchoolClass, disp_class_id)
                        c.academic_session_id = self.sess_2_id
                        db.session.commit()
                        proceed.set()

                t1 = threading.Thread(target=w_op_b)
                t2 = threading.Thread(target=w_mutate_class)
                t1.start()
                t2.start()
                t1.join(timeout=10)
                t2.join(timeout=10)

            self.assertEqual(len(errs_b), 1)
            self.assertIsInstance(errs_b[0], ValueError)
            self.assertIn("Destination school class does not belong to the destination academic session", str(errs_b[0]))

            # Restore disp_class.academic_session_id, delete disp_class, and race AcademicTerm deletion
            c_rest = db.session.get(SchoolClass, disp_class_id)
            c_rest.academic_session_id = disp_sess_id
            db.session.commit()

            # Case C: Concurrent ResultComputationRun created between pre-read and lock_school_shared
            entered_lock.clear()
            proceed.clear()
            flag_c = {"once": False}

            def hook_run_added(school_id):
                if not flag_c["once"]:
                    flag_c["once"] = True
                    entered_lock.set()
                    self.assertTrue(proceed.wait(timeout=5))
                return orig_lock_shared(school_id)

            errs_c = []
            with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_run_added):
                def w_op_c():
                    with self.app.app_context():
                        try:
                            StudentPlacementService.bulk_transfer_students(
                                self.principal_a_id,
                                self.sess_1_id,
                                self.term_1_1_id,
                                self.class_1a_id,
                                disp_sess_id,
                                disp_term_id,
                                disp_class_id,
                                [self.student_1_id],
                            )
                        except Exception as exc:
                            errs_c.append(exc)

                def w_create_run():
                    with self.app.app_context():
                        self.assertTrue(entered_lock.wait(timeout=5))
                        db.session.add(
                            ResultComputationRun(
                                school_id=self.school_a_id,
                                academic_session_id=disp_sess_id,
                                academic_term_id=disp_term_id,
                                school_class_id=disp_class_id,
                                computation_version=1,
                                divisor=1,
                                student_count=0,
                                computed_by=self.principal_a_id,
                                is_active=True,
                                status=ResultComputationRun.STATUS_COMPUTED,
                            )
                        )
                        db.session.commit()
                        proceed.set()

                t1 = threading.Thread(target=w_op_c)
                t2 = threading.Thread(target=w_create_run)
                t1.start()
                t2.start()
                t1.join(timeout=10)
                t2.join(timeout=10)

            self.assertEqual(len(errs_c), 1)
            self.assertIsInstance(errs_c[0], ValueError)
            self.assertIn("active result computation run", str(errs_c[0]))

        finally:
            db.session.rollback()
            db.session.query(ResultComputationRun).filter_by(school_class_id=disp_class_id).delete(
                synchronize_session=False
            )
            db.session.query(StudentTermPlacement).filter_by(school_class_id=disp_class_id).delete(
                synchronize_session=False
            )
            db.session.query(SchoolClass).filter_by(id=disp_class_id).delete(synchronize_session=False)
            db.session.query(AcademicTerm).filter_by(id=disp_term_id).delete(synchronize_session=False)
            db.session.query(AcademicSession).filter_by(id=disp_sess_id).delete(synchronize_session=False)
            db.session.commit()

    def test_04_concurrent_transfer_vs_term_deletion_serializes_cleanly(self):
        """
        Live concurrency barrier: bulk_transfer_students() into target term vs AcademicTermService.delete_term()
        on an unused term. Either transfer wins and delete_term fails cleanly with dependency ValueError,
        or delete_term wins and transfer fails cleanly with term-not-found ValueError (zero FK errors).
        """
        t_sess = AcademicSession(
            school_id=self.school_a_id,
            name="2031/2032 TermDeleteRace",
            start_date=date(2031, 9, 1),
            end_date=date(2032, 7, 31),
            is_active=False,
        )
        db.session.add(t_sess)
        db.session.flush()
        t_term = AcademicTerm(
            academic_session_id=t_sess.id,
            name="First Term",
            term_number=1,
            start_date=date(2031, 9, 1),
            end_date=date(2031, 12, 15),
            is_active=False,
        )
        db.session.add(t_term)
        db.session.flush()
        t_class = SchoolClass(
            school_id=self.school_a_id,
            academic_session_id=t_sess.id,
            level="JS 1",
            arm="RaceTerm",
        )
        db.session.add(t_class)
        db.session.commit()
        t_sess_id, t_term_id, t_class_id = t_sess.id, t_term.id, t_class.id

        self._seed_placement(self.student_1_id, self.sess_1_id, self.term_1_1_id, self.class_1a_id)

        try:
            barrier = threading.Barrier(2)
            outcome = {"transfer_ok": False, "transfer_err": None, "delete_ok": False, "delete_err": None}

            def w_transfer():
                with self.app.app_context():
                    try:
                        barrier.wait(timeout=5)
                        StudentPlacementService.bulk_transfer_students(
                            self.principal_a_id,
                            self.sess_1_id,
                            self.term_1_1_id,
                            self.class_1a_id,
                            t_sess_id,
                            t_term_id,
                            t_class_id,
                            [self.student_1_id],
                        )
                        outcome["transfer_ok"] = True
                    except Exception as exc:
                        outcome["transfer_err"] = exc
                    finally:
                        db.session.remove()

            def w_delete():
                with self.app.app_context():
                    try:
                        barrier.wait(timeout=5)
                        AcademicTermService.delete_term(self.principal_a_id, t_term_id)
                        outcome["delete_ok"] = True
                    except Exception as exc:
                        outcome["delete_err"] = exc
                    finally:
                        db.session.remove()

            t1 = threading.Thread(target=w_transfer)
            t2 = threading.Thread(target=w_delete)
            t1.start()
            t2.start()
            t1.join(timeout=15)
            t2.join(timeout=15)

            self.assertNotEqual(outcome["transfer_ok"], outcome["delete_ok"], f"Outcome: {outcome}")
            if outcome["transfer_ok"]:
                self.assertIsInstance(outcome["delete_err"], ValueError)
                self.assertIn("dependent student term placements exist", str(outcome["delete_err"]))
            else:
                self.assertIsInstance(outcome["transfer_err"], ValueError)
                self.assertIn("not found", str(outcome["transfer_err"]))
        finally:
            db.session.rollback()
            db.session.query(StudentTermPlacement).delete(synchronize_session=False)
            db.session.query(StudentEnrollment).delete(synchronize_session=False)
            db.session.query(SchoolClass).filter_by(id=t_class_id).delete(synchronize_session=False)
            db.session.query(AcademicTerm).filter_by(id=t_term_id).delete(synchronize_session=False)
            db.session.query(AcademicSession).filter_by(id=t_sess_id).delete(synchronize_session=False)
            db.session.commit()

    def test_05_concurrent_opposite_direction_transfers_complete_without_deadlock(self):
        """
        Live concurrency barrier: Thread 1 moves student_1 (class_1a -> class_1b) while
        Thread 2 moves student_2 (class_1b -> class_1a) in the same term simultaneously.
        Deterministic SchoolClass ascending-ID locking prevents deadlocks and both succeed.
        """
        self._seed_placement(self.student_1_id, self.sess_1_id, self.term_1_1_id, self.class_1a_id)
        self._seed_placement(self.student_2_id, self.sess_1_id, self.term_1_1_id, self.class_1b_id)

        barrier = threading.Barrier(2)
        errors = []

        def w_move(s_id, src_cls, dst_cls):
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    StudentPlacementService.bulk_transfer_students(
                        self.principal_a_id,
                        self.sess_1_id,
                        self.term_1_1_id,
                        src_cls,
                        self.sess_1_id,
                        self.term_1_1_id,
                        dst_cls,
                        [s_id],
                    )
                except Exception as exc:
                    errors.append(exc)
                finally:
                    db.session.remove()

        t1 = threading.Thread(target=w_move, args=(self.student_1_id, self.class_1a_id, self.class_1b_id))
        t2 = threading.Thread(target=w_move, args=(self.student_2_id, self.class_1b_id, self.class_1a_id))
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)

        self.assertEqual(errors, [], f"Opposite-direction transfers raised errors: {errors}")

        db.session.expire_all()
        p1 = (
            StudentTermPlacement.query.join(StudentEnrollment)
            .filter(
                StudentEnrollment.student_id == self.student_1_id,
                StudentTermPlacement.academic_term_id == self.term_1_1_id,
                StudentTermPlacement.is_current.is_(True),
            )
            .all()
        )
        p2 = (
            StudentTermPlacement.query.join(StudentEnrollment)
            .filter(
                StudentEnrollment.student_id == self.student_2_id,
                StudentTermPlacement.academic_term_id == self.term_1_1_id,
                StudentTermPlacement.is_current.is_(True),
            )
            .all()
        )
        self.assertEqual(len(p1), 1)
        self.assertEqual(p1[0].school_class_id, self.class_1b_id)
        self.assertEqual(len(p2), 1)
        self.assertEqual(p2[0].school_class_id, self.class_1a_id)

    def test_07_same_term_transfer_blocked_when_active_scratch_card_exists_and_succeeds_after_revoke(self):
        """
        Same-term transfer is blocked if an ACTIVE ScratchCard exists for the source term,
        and succeeds once the active ScratchCard is revoked without mutating the old card's school_class_id.
        """
        self._seed_placement(
            self.student_1_id,
            self.sess_1_id,
            self.term_1_1_id,
            self.class_1a_id,
        )

        card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.sa_a_id,
            school_id=self.school_a_id,
            student_id=self.student_1_id,
            academic_session_id=self.sess_1_id,
            academic_term_id=self.term_1_1_id,
        )

        with self.assertRaises(ValueError) as ctx:
            StudentPlacementService.bulk_transfer_students(
                self.principal_a_id,
                self.sess_1_id,
                self.term_1_1_id,
                self.class_1a_id,
                self.sess_1_id,
                self.term_1_1_id,
                self.class_1b_id,
                [self.student_1_id],
            )
        self.assertIn("active scratch card", str(ctx.exception).lower())

        # Revoke card -> same-term transfer now succeeds and card retains original school_class_id
        ScratchCardService.revoke_scratch_card(self.sa_a_id, card.id)
        res = StudentPlacementService.bulk_transfer_students(
            self.principal_a_id,
            self.sess_1_id,
            self.term_1_1_id,
            self.class_1a_id,
            self.sess_1_id,
            self.term_1_1_id,
            self.class_1b_id,
            [self.student_1_id],
        )
        self.assertEqual(res["students_processed"], 1)
        db.session.expire_all()
        refreshed_card = db.session.get(ScratchCard, card.id)
        self.assertEqual(refreshed_card.status, ScratchCard.STATUS_REVOKED)
        self.assertEqual(refreshed_card.school_class_id, self.class_1a_id)

        # Clean up & move student_1 back to class_1a
        ScratchCard.query.filter_by(id=card.id).delete(synchronize_session=False)
        db.session.commit()
        StudentPlacementService.bulk_transfer_students(
            self.principal_a_id,
            self.sess_1_id,
            self.term_1_1_id,
            self.class_1b_id,
            self.sess_1_id,
            self.term_1_1_id,
            self.class_1a_id,
            [self.student_1_id],
        )

    def test_08_concurrent_caller_deactivation_role_revocation_and_scope_change_rejected(self):
        """
        Concurrency revalidation regression test:
        After passing initial pre-lock authorization, if concurrently before School lock acquisition:
        1. Calling user is deactivated (is_active=False) -> ValueError('User account is inactive.')
        2. Calling user loses move_students role/permission -> PermissionError
        3. Calling user's school_id is reassigned to another school -> PermissionError
        All cases must abort cleanly without altering StudentTermPlacement rows.
        """
        _, src_pl_id = self._seed_placement(
            self.student_1_id, self.sess_1_id, self.term_1_1_id, self.class_1a_id, with_score=False
        )

        temp_principal = User(
            full_name="Temp Transfer Principal",
            email="temp_transfer_principal@test.com",
            phone="08090009988",
            school_id=self.school_a_id,
            password_hash=generate_password_hash("TempPass123!"),
            is_active=True,
        )
        db.session.add(temp_principal)
        db.session.flush()
        temp_role = UserRole(
            user_id=temp_principal.id,
            role_id=self.role_principal.id,
            school_id=self.school_a_id,
        )
        db.session.add(temp_role)
        db.session.commit()
        temp_principal_id = temp_principal.id

        orig_lock_shared = ScoreEntryControlLockService.lock_school_shared

        try:
            # Scenario 1: Concurrent caller deactivation
            entered = threading.Event()
            proceed = threading.Event()
            flag_1 = {"once": False}

            def hook_1(school_id):
                if not flag_1["once"]:
                    flag_1["once"] = True
                    entered.set()
                    self.assertTrue(proceed.wait(timeout=5))
                return orig_lock_shared(school_id)

            errs_1 = []
            with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_1):
                def w_transfer_1():
                    with self.app.app_context():
                        try:
                            StudentPlacementService.bulk_transfer_students(
                                temp_principal_id,
                                self.sess_1_id,
                                self.term_1_1_id,
                                self.class_1a_id,
                                self.sess_1_id,
                                self.term_1_1_id,
                                self.class_1b_id,
                                [self.student_1_id],
                            )
                        except Exception as exc:
                            errs_1.append(exc)
                        finally:
                            db.session.remove()

                def w_deact_user():
                    with self.app.app_context():
                        self.assertTrue(entered.wait(timeout=5))
                        u = db.session.get(User, temp_principal_id)
                        u.is_active = False
                        db.session.commit()
                        proceed.set()
                        db.session.remove()

                t1 = threading.Thread(target=w_transfer_1)
                t2 = threading.Thread(target=w_deact_user)
                t1.start()
                t2.start()
                t1.join(timeout=10)
                t2.join(timeout=10)

            self.assertEqual(len(errs_1), 1)
            self.assertIsInstance(errs_1[0], ValueError)
            self.assertIn("inactive", str(errs_1[0]).lower())
            db.session.expire_all()
            pl = db.session.get(StudentTermPlacement, src_pl_id)
            self.assertTrue(pl.is_current)
            self.assertEqual(pl.school_class_id, self.class_1a_id)

            # Restore active status for Scenario 2: Role revocation
            u_rest = db.session.get(User, temp_principal_id)
            u_rest.is_active = True
            db.session.commit()

            entered.clear()
            proceed.clear()
            flag_2 = {"once": False}

            def hook_2(school_id):
                if not flag_2["once"]:
                    flag_2["once"] = True
                    entered.set()
                    self.assertTrue(proceed.wait(timeout=5))
                return orig_lock_shared(school_id)

            errs_2 = []
            with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_2):
                def w_transfer_2():
                    with self.app.app_context():
                        try:
                            StudentPlacementService.bulk_transfer_students(
                                temp_principal_id,
                                self.sess_1_id,
                                self.term_1_1_id,
                                self.class_1a_id,
                                self.sess_1_id,
                                self.term_1_1_id,
                                self.class_1b_id,
                                [self.student_1_id],
                            )
                        except Exception as exc:
                            errs_2.append(exc)
                        finally:
                            db.session.remove()

                def w_revoke_role():
                    with self.app.app_context():
                        self.assertTrue(entered.wait(timeout=5))
                        UserRole.query.filter_by(user_id=temp_principal_id).delete(
                            synchronize_session=False
                        )
                        db.session.commit()
                        proceed.set()
                        db.session.remove()

                t1 = threading.Thread(target=w_transfer_2)
                t2 = threading.Thread(target=w_revoke_role)
                t1.start()
                t2.start()
                t1.join(timeout=10)
                t2.join(timeout=10)

            self.assertEqual(len(errs_2), 1)
            self.assertIsInstance(errs_2[0], PermissionError)
            self.assertIn("permission to move students", str(errs_2[0]).lower())

            # Restore role, then Scenario 3: User.school_id reassigned concurrently
            db.session.add(
                UserRole(
                    user_id=temp_principal_id,
                    role_id=self.role_principal.id,
                    school_id=self.school_a_id,
                )
            )
            db.session.commit()

            entered.clear()
            proceed.clear()
            flag_3 = {"once": False}

            def hook_3(school_id):
                if not flag_3["once"]:
                    flag_3["once"] = True
                    entered.set()
                    self.assertTrue(proceed.wait(timeout=5))
                return orig_lock_shared(school_id)

            errs_3 = []
            with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_3):
                def w_transfer_3():
                    with self.app.app_context():
                        try:
                            StudentPlacementService.bulk_transfer_students(
                                temp_principal_id,
                                self.sess_1_id,
                                self.term_1_1_id,
                                self.class_1a_id,
                                self.sess_1_id,
                                self.term_1_1_id,
                                self.class_1b_id,
                                [self.student_1_id],
                            )
                        except Exception as exc:
                            errs_3.append(exc)
                        finally:
                            db.session.remove()

                def w_move_user_school():
                    with self.app.app_context():
                        self.assertTrue(entered.wait(timeout=5))
                        u = db.session.get(User, temp_principal_id)
                        u.school_id = self.school_b_id
                        db.session.commit()
                        proceed.set()
                        db.session.remove()

                t1 = threading.Thread(target=w_transfer_3)
                t2 = threading.Thread(target=w_move_user_school)
                t1.start()
                t2.start()
                t1.join(timeout=10)
                t2.join(timeout=10)

            self.assertEqual(len(errs_3), 1)
            self.assertIsInstance(errs_3[0], PermissionError)
            self.assertIn("another school", str(errs_3[0]).lower())
        finally:
            UserRole.query.filter_by(user_id=temp_principal_id).delete(synchronize_session=False)
            User.query.filter_by(id=temp_principal_id).delete(synchronize_session=False)
            db.session.commit()

    def test_09_same_term_score_deletion_only_removes_source_class_and_term_scores(self):
        """
        Verifies same-term transfer score deletion removes ONLY scores belonging to
        the transferred students in the exact (source_class, source_term), preserving
        other students' scores and historical/other-term scores.
        """
        enr_1, _ = self._seed_placement(
            self.student_1_id, self.sess_1_id, self.term_1_1_id, self.class_1a_id, with_score=True
        )
        self._seed_placement(
            self.student_2_id, self.sess_1_id, self.term_1_1_id, self.class_1a_id, with_score=True
        )

        # Also create an offering & score for student_1 in term_1_2 (different term, same class)
        off_term2 = ClassSubjectOffering(
            school_class_id=self.class_1a_id,
            subject_id=self.subject_math.id,
            academic_term_id=self.term_1_2_id,
            display_order=1,
            is_active=True,
        )
        db.session.add(off_term2)
        db.session.flush()
        score_term2 = StudentSubjectScore(
            student_id=self.student_1_id,
            class_subject_offering_id=off_term2.id,
            ca_score=30,
            exam_score=50,
            entered_by=self.teacher_a_id,
        )
        db.session.add(score_term2)
        db.session.commit()
        off_term2_id = off_term2.id
        score_term2_id = score_term2.id

        try:
            res = StudentPlacementService.bulk_transfer_students(
                calling_user=self.principal_a_id,
                source_academic_session_id=self.sess_1_id,
                source_academic_term_id=self.term_1_1_id,
                source_school_class_id=self.class_1a_id,
                destination_academic_session_id=self.sess_1_id,
                destination_academic_term_id=self.term_1_1_id,
                destination_school_class_id=self.class_1b_id,
                student_ids=[self.student_1_id],
                confirm_score_deletion=True,
            )
            self.assertEqual(res["students_processed"], 1)

            db.session.expire_all()
            # student_1's source (class_1a, term_1_1) score is deleted
            self.assertEqual(
                StudentSubjectScore.query.join(ClassSubjectOffering).filter(
                    StudentSubjectScore.student_id == self.student_1_id,
                    ClassSubjectOffering.school_class_id == self.class_1a_id,
                    ClassSubjectOffering.academic_term_id == self.term_1_1_id,
                ).count(),
                0,
            )
            # student_1's term_1_2 score and student_2's (class_1a, term_1_1) score remain intact
            self.assertIsNotNone(db.session.get(StudentSubjectScore, score_term2_id))
            self.assertEqual(
                StudentSubjectScore.query.join(ClassSubjectOffering).filter(
                    StudentSubjectScore.student_id == self.student_2_id,
                    ClassSubjectOffering.school_class_id == self.class_1a_id,
                    ClassSubjectOffering.academic_term_id == self.term_1_1_id,
                ).count(),
                1,
            )
            _ = enr_1
        finally:
            StudentSubjectScore.query.filter_by(id=score_term2_id).delete(synchronize_session=False)
            ClassSubjectOffering.query.filter_by(id=off_term2_id).delete(synchronize_session=False)
            db.session.commit()

    def test_10_concurrent_overlapping_transfers_for_same_student_and_dest_placement_uniqueness(self):
        """
        Live PostgreSQL concurrency tests:
        1. Same-term overlapping transfers of the same student (class_1a -> class_1b vs class_1a -> class_1c):
           Student/SchoolClass locks serialize cleanly; only one succeeds, leaving exactly one
           is_current=True placement for (student_1, term_1_1).
        2. Different-term concurrent transfers of the same student into two classes of term_1_2:
           Only one creates the current destination placement in term_1_2; the other rejects cleanly
           and at most one is_current=True placement exists for (student_1, term_1_2).
        """
        class_1c = SchoolClass(
            school_id=self.school_a_id,
            academic_session_id=self.sess_1_id,
            level="JS 1",
            arm="C",
        )
        db.session.add(class_1c)
        db.session.commit()
        class_1c_id = class_1c.id

        try:
            # Part A: Same-term overlapping transfers for student_1
            enr_1, _ = self._seed_placement(
                self.student_1_id, self.sess_1_id, self.term_1_1_id, self.class_1a_id, with_score=False
            )
            barrier_a = threading.Barrier(2)
            results_a = []

            def w_same_term(dst_cls_id):
                with self.app.app_context():
                    try:
                        barrier_a.wait(timeout=5)
                        res = StudentPlacementService.bulk_transfer_students(
                            self.principal_a_id,
                            self.sess_1_id,
                            self.term_1_1_id,
                            self.class_1a_id,
                            self.sess_1_id,
                            self.term_1_1_id,
                            dst_cls_id,
                            [self.student_1_id],
                        )
                        results_a.append(("OK", dst_cls_id, res["students_processed"]))
                    except ValueError as exc:
                        db.session.rollback()
                        results_a.append(("REJECTED", dst_cls_id, str(exc)))
                    except Exception as exc:
                        db.session.rollback()
                        results_a.append(("ERR", dst_cls_id, type(exc).__name__, str(exc)))
                    finally:
                        db.session.remove()

            t1 = threading.Thread(target=w_same_term, args=(self.class_1b_id,))
            t2 = threading.Thread(target=w_same_term, args=(class_1c_id,))
            t1.start()
            t2.start()
            t1.join(timeout=15)
            t2.join(timeout=15)

            ok_a = [r for r in results_a if r[0] == "OK"]
            rej_a = [r for r in results_a if r[0] == "REJECTED"]
            self.assertEqual(len(ok_a), 1, f"Expected 1 winner in Part A, got: {results_a}")
            self.assertEqual(len(rej_a), 1, f"Expected 1 clean rejection in Part A, got: {results_a}")

            db.session.expire_all()
            current_t1 = StudentTermPlacement.query.filter_by(
                student_enrollment_id=enr_1,
                academic_term_id=self.term_1_1_id,
                is_current=True,
            ).all()
            self.assertEqual(len(current_t1), 1)
            self.assertEqual(current_t1[0].school_class_id, ok_a[0][1])

            # Part B: Different-term overlapping transfers into term_1_2 (destination placement uniqueness)
            src_cls_t1 = ok_a[0][1]
            barrier_b = threading.Barrier(2)
            results_b = []

            def w_diff_term(dst_cls_id):
                with self.app.app_context():
                    try:
                        barrier_b.wait(timeout=5)
                        res = StudentPlacementService.bulk_transfer_students(
                            self.principal_a_id,
                            self.sess_1_id,
                            self.term_1_1_id,
                            src_cls_t1,
                            self.sess_1_id,
                            self.term_1_2_id,
                            dst_cls_id,
                            [self.student_1_id],
                        )
                        results_b.append(("OK", dst_cls_id, res["students_processed"]))
                    except ValueError as exc:
                        db.session.rollback()
                        results_b.append(("REJECTED", dst_cls_id, str(exc)))
                    except Exception as exc:
                        db.session.rollback()
                        results_b.append(("ERR", dst_cls_id, type(exc).__name__, str(exc)))
                    finally:
                        db.session.remove()

            t3 = threading.Thread(target=w_diff_term, args=(self.class_1a_id,))
            t4 = threading.Thread(target=w_diff_term, args=(self.class_1b_id,))
            t3.start()
            t4.start()
            t3.join(timeout=15)
            t4.join(timeout=15)

            ok_b = [r for r in results_b if r[0] == "OK"]
            rej_b = [r for r in results_b if r[0] == "REJECTED"]
            self.assertEqual(len(ok_b), 1, f"Expected 1 winner in Part B, got: {results_b}")
            self.assertEqual(len(rej_b), 1, f"Expected 1 clean rejection in Part B, got: {results_b}")
            self.assertIn("already has a current placement", rej_b[0][2].lower())

            db.session.expire_all()
            current_t2 = StudentTermPlacement.query.filter_by(
                student_enrollment_id=enr_1,
                academic_term_id=self.term_1_2_id,
                is_current=True,
            ).all()
            self.assertEqual(len(current_t2), 1)
            self.assertEqual(current_t2[0].school_class_id, ok_b[0][1])
        finally:
            StudentTermPlacement.query.filter_by(school_class_id=class_1c_id).delete(
                synchronize_session=False
            )
            SchoolClass.query.filter_by(id=class_1c_id).delete(synchronize_session=False)
            db.session.commit()

    def test_11_concurrent_same_term_transfer_and_scratch_card_generation_or_revocation(self):
        """
        Live PostgreSQL concurrency tests:
        1. Racing bulk_transfer_students() (class_1a -> class_1b) vs ScratchCardService.generate_scratch_card():
           Both serialize via School -> ... -> SchoolClass -> Student; any resulting ACTIVE card's
           school_class_id must strictly equal student_1's final current StudentTermPlacement class.
        2. Racing bulk_transfer_students() (class_1a -> class_1b) vs ScratchCardService.revoke_scratch_card():
           Revoked card permanently preserves original school_class_id == class_1a, and transfer
           either rejects (if it ran before revocation commit) or succeeds cleanly (after revocation).
        """
        self._seed_placement(self.student_1_id, self.sess_1_id, self.term_1_1_id, self.class_1a_id)

        try:
            # Part A: Transfer vs ScratchCard generation
            barrier_a = threading.Barrier(2)
            res_a = {}

            def w_transfer_a():
                with self.app.app_context():
                    try:
                        barrier_a.wait(timeout=5)
                        StudentPlacementService.bulk_transfer_students(
                            self.principal_a_id,
                            self.sess_1_id,
                            self.term_1_1_id,
                            self.class_1a_id,
                            self.sess_1_id,
                            self.term_1_1_id,
                            self.class_1b_id,
                            [self.student_1_id],
                        )
                        res_a["transfer"] = ("OK",)
                    except ValueError as exc:
                        db.session.rollback()
                        res_a["transfer"] = ("REJECTED", str(exc))
                    except Exception as exc:
                        db.session.rollback()
                        res_a["transfer"] = ("ERR", type(exc).__name__, str(exc))
                    finally:
                        db.session.remove()

            def w_gen_a():
                with self.app.app_context():
                    try:
                        barrier_a.wait(timeout=5)
                        card, _ = ScratchCardService.generate_scratch_card(
                            calling_user=self.sa_a_id,
                            school_id=self.school_a_id,
                            student_id=self.student_1_id,
                            academic_session_id=self.sess_1_id,
                            academic_term_id=self.term_1_1_id,
                        )
                        res_a["card"] = ("OK", card.id, card.school_class_id)
                    except Exception as exc:
                        db.session.rollback()
                        res_a["card"] = ("ERR", type(exc).__name__, str(exc))
                    finally:
                        db.session.remove()

            t1 = threading.Thread(target=w_transfer_a)
            t2 = threading.Thread(target=w_gen_a)
            t1.start()
            t2.start()
            t1.join(timeout=15)
            t2.join(timeout=15)

            self.assertEqual(res_a["card"][0], "OK", f"Card generation error: {res_a}")
            db.session.expire_all()
            current_pl = (
                StudentTermPlacement.query.join(StudentEnrollment)
                .filter(
                    StudentEnrollment.student_id == self.student_1_id,
                    StudentTermPlacement.academic_term_id == self.term_1_1_id,
                    StudentTermPlacement.is_current.is_(True),
                )
                .all()
            )
            self.assertEqual(len(current_pl), 1)
            active_cards = ScratchCard.query.filter_by(
                student_id=self.student_1_id,
                academic_term_id=self.term_1_1_id,
                status=ScratchCard.STATUS_ACTIVE,
            ).all()
            self.assertEqual(len(active_cards), 1)
            self.assertEqual(active_cards[0].school_class_id, current_pl[0].school_class_id)
            if res_a["transfer"][0] == "REJECTED":
                self.assertIn("active scratch card", res_a["transfer"][1].lower())
                self.assertEqual(current_pl[0].school_class_id, self.class_1a_id)
            else:
                self.assertEqual(res_a["transfer"][0], "OK")
                self.assertEqual(current_pl[0].school_class_id, self.class_1b_id)

            # Part B: Ensure student_1 is placed in class_1a with an active card, then race transfer vs revoke
            ScratchCard.query.filter_by(student_id=self.student_1_id).delete(synchronize_session=False)
            db.session.commit()
            if current_pl[0].school_class_id != self.class_1a_id:
                StudentPlacementService.bulk_transfer_students(
                    self.principal_a_id,
                    self.sess_1_id,
                    self.term_1_1_id,
                    current_pl[0].school_class_id,
                    self.sess_1_id,
                    self.term_1_1_id,
                    self.class_1a_id,
                    [self.student_1_id],
                )
            card_b, _ = ScratchCardService.generate_scratch_card(
                calling_user=self.sa_a_id,
                school_id=self.school_a_id,
                student_id=self.student_1_id,
                academic_session_id=self.sess_1_id,
                academic_term_id=self.term_1_1_id,
            )
            card_b_id = card_b.id

            barrier_b = threading.Barrier(2)
            res_b = {}

            def w_transfer_b():
                with self.app.app_context():
                    try:
                        barrier_b.wait(timeout=5)
                        StudentPlacementService.bulk_transfer_students(
                            self.principal_a_id,
                            self.sess_1_id,
                            self.term_1_1_id,
                            self.class_1a_id,
                            self.sess_1_id,
                            self.term_1_1_id,
                            self.class_1b_id,
                            [self.student_1_id],
                        )
                        res_b["transfer"] = ("OK",)
                    except ValueError as exc:
                        db.session.rollback()
                        res_b["transfer"] = ("REJECTED", str(exc))
                    except Exception as exc:
                        db.session.rollback()
                        res_b["transfer"] = ("ERR", type(exc).__name__, str(exc))
                    finally:
                        db.session.remove()

            def w_revoke_b():
                with self.app.app_context():
                    try:
                        barrier_b.wait(timeout=5)
                        revoked = ScratchCardService.revoke_scratch_card(self.sa_a_id, card_b_id)
                        res_b["revoke"] = ("OK", revoked.status, revoked.school_class_id)
                    except Exception as exc:
                        db.session.rollback()
                        res_b["revoke"] = ("ERR", type(exc).__name__, str(exc))
                    finally:
                        db.session.remove()

            t3 = threading.Thread(target=w_transfer_b)
            t4 = threading.Thread(target=w_revoke_b)
            t3.start()
            t4.start()
            t3.join(timeout=15)
            t4.join(timeout=15)

            self.assertEqual(res_b["revoke"][0], "OK", f"Revoke error: {res_b}")
            db.session.expire_all()
            card_b_db = db.session.get(ScratchCard, card_b_id)
            self.assertEqual(card_b_db.status, ScratchCard.STATUS_REVOKED)
            self.assertEqual(card_b_db.school_class_id, self.class_1a_id)
            self.assertIn(res_b["transfer"][0], ("OK", "REJECTED"), f"Unexpected transfer outcome: {res_b}")
            if res_b["transfer"][0] == "REJECTED":
                self.assertIn("active scratch card", res_b["transfer"][1].lower())
        finally:
            ScratchCard.query.filter_by(student_id=self.student_1_id).delete(synchronize_session=False)
            db.session.commit()

    def test_12_concurrent_same_term_transfer_and_score_entry_serialize_atomically(self):
        """
        Live PostgreSQL concurrency test:
        Races same-term bulk_transfer_students() (class_1a -> class_1b, confirm_score_deletion=True)
        against StudentSubjectScoreService.create_score() for offering_1a in class_1a.
        Canonical School -> SchoolClass (FOR UPDATE) lock order prevents deadlocks and leaves zero
        stale StudentSubjectScore rows in (class_1a, term_1_1) after student_1 moves to class_1b.
        """
        self._seed_placement(self.student_1_id, self.sess_1_id, self.term_1_1_id, self.class_1a_id)
        sta = SubjectTeacherAssignment(
            teacher_id=self.teacher_a_id,
            subject_id=self.subject_math.id,
            school_class_id=self.class_1a_id,
            academic_term_id=self.term_1_1_id,
            is_active=True,
        )
        db.session.add(sta)
        db.session.commit()
        sta_id = sta.id

        try:
            barrier = threading.Barrier(2)
            outcomes = {}

            def w_transfer():
                with self.app.app_context():
                    try:
                        barrier.wait(timeout=5)
                        StudentPlacementService.bulk_transfer_students(
                            self.principal_a_id,
                            self.sess_1_id,
                            self.term_1_1_id,
                            self.class_1a_id,
                            self.sess_1_id,
                            self.term_1_1_id,
                            self.class_1b_id,
                            [self.student_1_id],
                            confirm_score_deletion=True,
                        )
                        outcomes["transfer"] = ("OK",)
                    except Exception as exc:
                        db.session.rollback()
                        outcomes["transfer"] = ("ERR", type(exc).__name__, str(exc))
                    finally:
                        db.session.remove()

            def w_create_score():
                with self.app.app_context():
                    try:
                        barrier.wait(timeout=5)
                        sc = StudentSubjectScoreService.create_score(
                            calling_user=self.teacher_a_id,
                            student_id=self.student_1_id,
                            class_subject_offering_id=self.offering_1a_id,
                            ca_score=30,
                            exam_score=55,
                        )
                        outcomes["score"] = ("OK", sc.id)
                    except (ValueError, PermissionError) as exc:
                        db.session.rollback()
                        outcomes["score"] = ("REJECTED", type(exc).__name__, str(exc))
                    except Exception as exc:
                        db.session.rollback()
                        outcomes["score"] = ("ERR", type(exc).__name__, str(exc))
                    finally:
                        db.session.remove()

            t1 = threading.Thread(target=w_transfer)
            t2 = threading.Thread(target=w_create_score)
            t1.start()
            t2.start()
            t1.join(timeout=15)
            t2.join(timeout=15)

            self.assertEqual(outcomes["transfer"], ("OK",), f"Transfer failed: {outcomes}")
            self.assertIn(outcomes["score"][0], ("OK", "REJECTED"), f"Score error: {outcomes}")

            db.session.expire_all()
            current_pl = (
                StudentTermPlacement.query.join(StudentEnrollment)
                .filter(
                    StudentEnrollment.student_id == self.student_1_id,
                    StudentTermPlacement.academic_term_id == self.term_1_1_id,
                    StudentTermPlacement.is_current.is_(True),
                )
                .all()
            )
            self.assertEqual(len(current_pl), 1)
            self.assertEqual(current_pl[0].school_class_id, self.class_1b_id)
            self.assertEqual(
                StudentSubjectScore.query.filter_by(
                    student_id=self.student_1_id,
                    class_subject_offering_id=self.offering_1a_id,
                ).count(),
                0,
            )
        finally:
            StudentSubjectScoreAudit.query.filter_by(school_id=self.school_a_id).delete(
                synchronize_session=False
            )
            SubjectTeacherAssignment.query.filter_by(id=sta_id).delete(synchronize_session=False)
            db.session.commit()

    def test_13_concurrent_transfer_and_active_result_computation_serialize_atomically(self):
        """
        Live PostgreSQL concurrency test:
        Races same-term bulk_transfer_students() (class_1a -> class_1b, confirm_score_deletion=True)
        against ResultComputationService.compute_results() on (class_1a, term_1_1).
        Both serialize on SchoolClass (FOR UPDATE): either compute_results creates the active
        run and transfer rejects cleanly, or transfer moves student_1 out first and computation
        rejects empty roster cleanly, with at most one active ResultComputationRun in DB.
        """
        self._seed_placement(
            self.student_1_id, self.sess_1_id, self.term_1_1_id, self.class_1a_id, with_score=True
        )
        band = ResultGradingBand(
            school_id=self.school_a_id,
            grade="A",
            min_score=0,
            max_score=100,
            remark="Pass",
            display_order=1,
        )
        db.session.add(band)
        db.session.commit()
        band_id = band.id

        try:
            barrier = threading.Barrier(2)
            outcomes = {}

            def w_transfer():
                with self.app.app_context():
                    try:
                        barrier.wait(timeout=5)
                        StudentPlacementService.bulk_transfer_students(
                            self.principal_a_id,
                            self.sess_1_id,
                            self.term_1_1_id,
                            self.class_1a_id,
                            self.sess_1_id,
                            self.term_1_1_id,
                            self.class_1b_id,
                            [self.student_1_id],
                            confirm_score_deletion=True,
                        )
                        outcomes["transfer"] = ("OK",)
                    except ValueError as exc:
                        db.session.rollback()
                        outcomes["transfer"] = ("REJECTED", str(exc))
                    except Exception as exc:
                        db.session.rollback()
                        outcomes["transfer"] = ("ERR", type(exc).__name__, str(exc))
                    finally:
                        db.session.remove()

            def w_compute():
                with self.app.app_context():
                    try:
                        barrier.wait(timeout=5)
                        run = ResultComputationService.compute_results(
                            calling_user=self.principal_a_id,
                            school_id=self.school_a_id,
                            academic_session_id=self.sess_1_id,
                            academic_term_id=self.term_1_1_id,
                            school_class_id=self.class_1a_id,
                        )
                        outcomes["compute"] = ("OK", run.id)
                    except ValueError as exc:
                        db.session.rollback()
                        outcomes["compute"] = ("REJECTED", str(exc))
                    except Exception as exc:
                        db.session.rollback()
                        outcomes["compute"] = ("ERR", type(exc).__name__, str(exc))
                    finally:
                        db.session.remove()

            t1 = threading.Thread(target=w_transfer)
            t2 = threading.Thread(target=w_compute)
            t1.start()
            t2.start()
            t1.join(timeout=15)
            t2.join(timeout=15)

            # Exactly one wins in this empty-except-student_1 class scenario
            self.assertNotEqual(
                outcomes["transfer"][0] == "OK",
                outcomes["compute"][0] == "OK",
                f"Unexpected mutual outcome: {outcomes}",
            )
            db.session.expire_all()
            active_runs = ResultComputationRun.query.filter_by(
                school_class_id=self.class_1a_id,
                academic_term_id=self.term_1_1_id,
                is_active=True,
            ).all()
            self.assertLessEqual(len(active_runs), 1)
            if outcomes["compute"][0] == "OK":
                self.assertIn("active result computation run", outcomes["transfer"][1].lower())
                self.assertEqual(len(active_runs), 1)
            else:
                self.assertIn("no students are currently placed", outcomes["compute"][1].lower())
                self.assertEqual(len(active_runs), 0)
        finally:
            StudentSubjectResult.query.delete(synchronize_session=False)
            StudentTermResult.query.delete(synchronize_session=False)
            ResultComputationRun.query.delete(synchronize_session=False)
            ResultGradingBand.query.filter_by(id=band_id).delete(synchronize_session=False)
            db.session.commit()

    def test_14_concurrent_offering_mutation_and_same_term_score_deletion(self):
        """
        Live PostgreSQL concurrency test:
        Races ClassSubjectOfferingService.update_offering(offering_1a_id, is_active=False)
        against same-term bulk_transfer_students() (confirm_score_deletion=True).
        Both serialize on School -> SchoolClass (FOR UPDATE) without deadlock, and student_1's
        score on offering_1a is always deleted cleanly regardless of whether offering_1a was
        deactivated before or after score deletion.
        """
        self._seed_placement(
            self.student_1_id, self.sess_1_id, self.term_1_1_id, self.class_1a_id, with_score=True
        )
        barrier = threading.Barrier(2)
        outcomes = {}

        try:
            def w_deactivate_offering():
                with self.app.app_context():
                    try:
                        barrier.wait(timeout=5)
                        off = ClassSubjectOfferingService.update_offering(
                            calling_user=self.principal_a_id,
                            offering_id=self.offering_1a_id,
                            is_active=False,
                        )
                        outcomes["offering"] = ("OK", off.is_active)
                    except Exception as exc:
                        db.session.rollback()
                        outcomes["offering"] = ("ERR", type(exc).__name__, str(exc))
                    finally:
                        db.session.remove()

            def w_transfer():
                with self.app.app_context():
                    try:
                        barrier.wait(timeout=5)
                        StudentPlacementService.bulk_transfer_students(
                            self.principal_a_id,
                            self.sess_1_id,
                            self.term_1_1_id,
                            self.class_1a_id,
                            self.sess_1_id,
                            self.term_1_1_id,
                            self.class_1b_id,
                            [self.student_1_id],
                            confirm_score_deletion=True,
                        )
                        outcomes["transfer"] = ("OK",)
                    except Exception as exc:
                        db.session.rollback()
                        outcomes["transfer"] = ("ERR", type(exc).__name__, str(exc))
                    finally:
                        db.session.remove()

            t1 = threading.Thread(target=w_deactivate_offering)
            t2 = threading.Thread(target=w_transfer)
            t1.start()
            t2.start()
            t1.join(timeout=15)
            t2.join(timeout=15)

            self.assertEqual(outcomes["offering"], ("OK", False), f"Offering update failed: {outcomes}")
            self.assertEqual(outcomes["transfer"], ("OK",), f"Transfer failed: {outcomes}")
            db.session.expire_all()
            self.assertFalse(db.session.get(ClassSubjectOffering, self.offering_1a_id).is_active)
            self.assertEqual(
                StudentSubjectScore.query.filter_by(
                    student_id=self.student_1_id,
                    class_subject_offering_id=self.offering_1a_id,
                ).count(),
                0,
            )
        finally:
            off_restore = db.session.get(ClassSubjectOffering, self.offering_1a_id)
            if off_restore:
                off_restore.is_active = True
            db.session.commit()
