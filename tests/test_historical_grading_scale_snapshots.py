from datetime import date, datetime, timezone
from decimal import Decimal
import secrets
import unittest
from unittest.mock import patch

from sqlalchemy import event
from sqlalchemy.exc import IntegrityError
from sqlalchemy.pool import StaticPool
from werkzeug.security import generate_password_hash

from app import create_app
from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.permission import Permission
from app.models.result_computation_run import ResultComputationRun
from app.models.result_computation_run_grading_band import ResultComputationRunGradingBand
from app.models.result_grading_band import ResultGradingBand
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.scratch_card import ScratchCard
from app.models.student import Student
from app.models.student_enrollment import StudentEnrollment
from app.models.student_subject_score import StudentSubjectScore
from app.models.student_term_placement import StudentTermPlacement
from app.models.student_term_result import StudentTermResult
from app.models.subject import Subject
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.school_service import SchoolService
from app.services.academic.student_subject_score_service import StudentSubjectScoreService
from app.services.result.public_result_service import PublicResultService
from app.services.result.report_card_pdf_service import ReportCardPdfService
from app.services.result.result_computation_service import ResultComputationService
from app.services.result.result_configuration_service import ResultConfigurationService
from app.services.result.scratch_card_service import ScratchCardService
from tests.test_schema_isolation_helper import create_test_school


class _SnapshotSQLiteMemoryConfig:
    ACADEMIXHIVE_ENV = "testing"
    TESTING = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    SQLALCHEMY_ENGINE_OPTIONS = {
        "connect_args": {"check_same_thread": False},
        "poolclass": StaticPool,
    }
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SECRET_KEY = "sqlite-snapshot-test-secret-key"
    JWT_SECRET_KEY = "sqlite-snapshot-jwt-secret-key-at-least-32-bytes"
    SCRATCH_CARD_HMAC_SECRET = "sqlite-snapshot-hmac-secret-at-least-32-bytes"
    CORS_ORIGINS = "http://localhost:5173"


class TestHistoricalGradingScaleSnapshots(unittest.TestCase):
    """
    Isolated SQLite in-memory suite verifying:
    - ResultComputationRunGradingBand model validation, constraints, immutability, cascades
    - Atomic snapshot persistence, ordering, rollback, and cross-school checks in compute_results()
    - PublicResultService historical report cards + PDF output remaining immune to band mutations
    - Integrity error when a run lacks grading scale snapshots (no fallback)
    - SchoolService.delete_school() validation and deletion order for snapshots
    """

    @classmethod
    def setUpClass(cls):
        cls.app = create_app(_SnapshotSQLiteMemoryConfig)
        cls.ctx = cls.app.app_context()
        cls.ctx.push()

        def _enable_sqlite_fk(dbapi_conn, _conn_record):
            dbapi_conn.create_function(
                "btrim",
                1,
                lambda val: val.strip() if isinstance(val, str) else val,
                deterministic=True,
            )
            dbapi_conn.create_function(
                "btrim",
                2,
                lambda val, chars: val.strip(chars) if isinstance(val, str) else val,
                deterministic=True,
            )
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.close()

        def _sqlite_ddl_compat(conn, cursor, statement, parameters, context, executemany):
            if "TRIM(BOTH FROM " in statement:
                statement = statement.replace("TRIM(BOTH FROM ", "TRIM(")
            if "pin ~ '^[0-9]{12}$'" in statement:
                statement = statement.replace(
                    "pin ~ '^[0-9]{12}$'",
                    "pin GLOB '[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]'",
                )
            if "pin_fingerprint ~ '^[0-9a-fA-F]{64}$'" in statement:
                statement = statement.replace(
                    "pin_fingerprint ~ '^[0-9a-fA-F]{64}$'",
                    "pin_fingerprint NOT GLOB '*[^0-9a-fA-F]*'",
                )
            if "CREATE UNIQUE INDEX uq_scratch_cards_active_student_scope " in statement and "WHERE" not in statement:
                statement = f"{statement} WHERE status = 'ACTIVE'"
            if "CREATE UNIQUE INDEX uq_active_result_computation_run_class_term " in statement and "WHERE" not in statement:
                statement = f"{statement} WHERE is_active = 1"
            elif "CREATE UNIQUE INDEX uq_academic_session_one_active_per_school " in statement and "WHERE" not in statement:
                statement = f"{statement} WHERE is_active = 1"
            elif "CREATE UNIQUE INDEX uq_academic_term_one_active_per_session " in statement and "WHERE" not in statement:
                statement = f"{statement} WHERE is_active = 1"
            elif "CREATE UNIQUE INDEX uq_student_term_placement_enrollment_term_current " in statement and "WHERE" not in statement:
                statement = f"{statement} WHERE is_current = 1"
            return statement, parameters

        cls._fk_listener = _enable_sqlite_fk
        cls._ddl_listener = _sqlite_ddl_compat
        event.listen(db.engine, "connect", cls._fk_listener)
        event.listen(db.engine, "before_cursor_execute", cls._ddl_listener, retval=True)
        db.create_all()

        # Seed minimal RBAC roles & permissions required for computation, configuration, and school deletion
        cls.role_super = Role(name="SUPER_ADMIN")
        cls.role_principal = Role(name="PRINCIPAL")
        cls.role_teacher = Role(name="TEACHER")
        db.session.add_all([cls.role_super, cls.role_principal, cls.role_teacher])
        db.session.flush()

        perm_names = [
            "manage_result_settings",
            "manage_result_computation",
            "publish_results",
            "unpublish_results",
            "view_results",
            "enter_scores",
            "view_score_sheets",
            "delete_school",
        ]
        perms = []
        for pname in perm_names:
            p = Permission(name=pname, description=pname)
            db.session.add(p)
            perms.append(p)
        db.session.flush()

        for p in perms:
            db.session.add(RolePermission(role_id=cls.role_super.id, permission_id=p.id))
            if p.name in (
                "manage_result_settings",
                "manage_result_computation",
                "publish_results",
                "unpublish_results",
                "view_results",
            ):
                db.session.add(RolePermission(role_id=cls.role_principal.id, permission_id=p.id))
            if p.name in ("enter_scores", "view_score_sheets"):
                db.session.add(RolePermission(role_id=cls.role_teacher.id, permission_id=p.id))

        cls.pw_hash = generate_password_hash("SnapshotPass123!")
        cls.super_admin = User(
            full_name="Super Admin",
            email="super@snapshots.test",
            phone="08010000000",
            school_id=None,
            password_hash=cls.pw_hash,
            is_active=True,
        )
        db.session.add(cls.super_admin)
        db.session.flush()
        db.session.add(
            UserRole(user_id=cls.super_admin.id, role_id=cls.role_super.id, school_id=None)
        )
        db.session.commit()

    @classmethod
    def tearDownClass(cls):
        try:
            event.remove(db.engine, "connect", cls._fk_listener)
        except Exception:
            pass
        try:
            event.remove(db.engine, "before_cursor_execute", cls._ddl_listener)
        except Exception:
            pass
        db.session.rollback()
        db.session.remove()
        db.engine.dispose()
        cls.ctx.pop()

    def setUp(self):
        db.session.rollback()

    def _create_school_context(self, tag: str, with_scores: bool = True):
        uid = f"{tag}_{secrets.token_hex(4)}"
        school = create_test_school(
            owner_id=self.super_admin.id,
            name=f"Snapshot School {uid}",
            email=f"{uid}@snapshots.test",
            phone=f"080{secrets.randbelow(90000000) + 10000000}",
            address=f"1 {uid} Street",
        )

        principal = User(
            full_name=f"Principal {uid}",
            email=f"principal_{uid}@snapshots.test",
            phone="08020000001",
            school_id=school.id,
            password_hash=self.pw_hash,
            is_active=True,
        )
        teacher = User(
            full_name=f"Teacher {uid}",
            email=f"teacher_{uid}@snapshots.test",
            phone="08020000002",
            school_id=school.id,
            password_hash=self.pw_hash,
            is_active=True,
        )
        db.session.add_all([principal, teacher])
        db.session.flush()
        db.session.add_all([
            UserRole(user_id=principal.id, role_id=self.role_principal.id, school_id=school.id),
            UserRole(user_id=teacher.id, role_id=self.role_teacher.id, school_id=school.id),
        ])

        session = AcademicSession(
            school_id=school.id,
            name=f"2026/{uid}",
            start_date=date(2026, 9, 1),
            end_date=date(2027, 7, 31),
            is_active=True,
        )
        db.session.add(session)
        db.session.flush()

        term = AcademicTerm(
            academic_session_id=session.id,
            name="First Term",
            term_number=1,
            start_date=date(2026, 9, 1),
            end_date=date(2026, 12, 15),
            is_active=True,
        )
        school_class = SchoolClass(school_id=school.id, academic_session_id=session.id, level="JSS 1", arm="A")
        subject = Subject(school_id=school.id, name="Mathematics", code=f"MTH-{uid[:6]}")
        db.session.add_all([term, school_class, subject])
        db.session.flush()

        offering = ClassSubjectOffering(
            school_class_id=school_class.id,
            subject_id=subject.id,
            academic_term_id=term.id,
            is_active=True,
            display_order=1,
        )
        db.session.add(offering)
        db.session.flush()

        db.session.add(
            SubjectTeacherAssignment(
                teacher_id=teacher.id,
                school_class_id=school_class.id,
                subject_id=subject.id,
                academic_term_id=term.id,
                is_active=True,
            )
        )

        student = Student(
            school_id=school.id,
            registration_number=f"REG-{uid}",
            first_name="Ada",
            surname="Okafor",
            date_of_birth=date(2012, 5, 10),
            gender="Female",
            is_active=True,
        )
        db.session.add(student)
        db.session.flush()

        enrollment = StudentEnrollment(
            student_id=student.id,
            academic_session_id=session.id,
            status="active",
            enrollment_date=date(2026, 9, 1),
        )
        db.session.add(enrollment)
        db.session.flush()

        placement = StudentTermPlacement(
            student_enrollment_id=enrollment.id,
            academic_term_id=term.id,
            school_class_id=school_class.id,
            placement_date=date(2026, 9, 1),
            is_current=True,
        )
        db.session.add(placement)
        db.session.flush()

        if with_scores:
            db.session.add(
                StudentSubjectScore(
                    class_subject_offering_id=offering.id,
                    student_id=student.id,
                    ca_score=32,
                    exam_score=48,
                    entered_by=teacher.id,
                )
            )
        db.session.commit()

        return {
            "school": school,
            "principal": principal,
            "teacher": teacher,
            "session": session,
            "term": term,
            "school_class": school_class,
            "subject": subject,
            "offering": offering,
            "student": student,
            "enrollment": enrollment,
            "placement": placement,
        }

    def _issue_scratch_card(self, ctx):
        pin = f"{secrets.randbelow(900000000000) + 100000000000:012d}"
        card = ScratchCard(
            school_id=ctx["school"].id,
            student_id=ctx["student"].id,
            school_class_id=ctx["school_class"].id,
            academic_session_id=ctx["session"].id,
            academic_term_id=ctx["term"].id,
            pin=pin,
            pin_fingerprint=ScratchCardService.generate_pin_fingerprint(pin),
            status=ScratchCard.STATUS_ACTIVE,
            created_by=ctx["principal"].id,
        )
        db.session.add(card)
        db.session.commit()
        return card, pin

    # =========================================================================
    # A. MODEL TESTS
    # =========================================================================

    def test_a01_to_a12_model_validation_constraints_immutability_and_cascades(self):
        ctx = self._create_school_context("model", with_scores=False)
        band = ResultGradingBand(
            school_id=ctx["school"].id,
            grade="A",
            min_score=70,
            max_score=100,
            remark="Excellent",
            display_order=1,
        )
        db.session.add(band)
        db.session.flush()

        run1 = ResultComputationRun(
            school_id=ctx["school"].id,
            academic_session_id=ctx["session"].id,
            academic_term_id=ctx["term"].id,
            school_class_id=ctx["school_class"].id,
            computation_version=1,
            status=ResultComputationRun.STATUS_UNLOCKED,
            is_active=False,
            divisor=1,
            student_count=1,
            computed_by=ctx["principal"].id,
        )
        run2 = ResultComputationRun(
            school_id=ctx["school"].id,
            academic_session_id=ctx["session"].id,
            academic_term_id=ctx["term"].id,
            school_class_id=ctx["school_class"].id,
            computation_version=2,
            status=ResultComputationRun.STATUS_COMPUTED,
            is_active=True,
            divisor=1,
            student_count=1,
            computed_by=ctx["principal"].id,
        )
        db.session.add_all([run1, run2])
        db.session.flush()

        # 1. Valid snapshot creation
        snap = ResultComputationRunGradingBand(
            computation_run_id=run1.id,
            source_grading_band_id=band.id,
            grade="  A  ",
            min_score=70,
            max_score=100,
            remark="  Excellent  ",
            display_order=1,
        )
        db.session.add(snap)
        db.session.commit()
        self.assertEqual(snap.grade, "A")
        self.assertEqual(snap.remark, "Excellent")
        self.assertIsNotNone(snap.created_at)

        # 2. Invalid min_score
        for bad_min in (-1, 101, None, True, "70", 70.5):
            with self.assertRaises(ValueError):
                ResultComputationRunGradingBand(
                    computation_run_id=run1.id, grade="X", min_score=bad_min, max_score=100, remark="R", display_order=2
                )

        # 3. Invalid max_score
        for bad_max in (-1, 101, None, False, "100", 99.5):
            with self.assertRaises(ValueError):
                ResultComputationRunGradingBand(
                    computation_run_id=run1.id, grade="X", min_score=0, max_score=bad_max, remark="R", display_order=2
                )

        # 4. min_score > max_score (DB CHECK constraint on insert)
        bad_range = ResultComputationRunGradingBand(
            computation_run_id=run1.id, grade="Z", min_score=80, max_score=60, remark="Invalid", display_order=2
        )
        db.session.add(bad_range)
        with self.assertRaises(IntegrityError):
            db.session.flush()
        db.session.rollback()

        # 5. Blank grade
        for bad_grade in ("", "   ", None, 123, True):
            with self.assertRaises(ValueError):
                ResultComputationRunGradingBand(
                    computation_run_id=run1.id, grade=bad_grade, min_score=50, max_score=69, remark="Good", display_order=2
                )

        # 6. Blank remark
        for bad_remark in ("", "   ", None, 123, False):
            with self.assertRaises(ValueError):
                ResultComputationRunGradingBand(
                    computation_run_id=run1.id, grade="B", min_score=50, max_score=69, remark=bad_remark, display_order=2
                )

        # 7. Invalid display_order
        for bad_ord in (0, -2, None, True, "1", 1.5):
            with self.assertRaises(ValueError):
                ResultComputationRunGradingBand(
                    computation_run_id=run1.id, grade="B", min_score=50, max_score=69, remark="Good", display_order=bad_ord
                )

        # 8. Duplicate grade within the same run
        dup_grade = ResultComputationRunGradingBand(
            computation_run_id=run1.id, grade="A", min_score=60, max_score=69, remark="Dup Grade", display_order=2
        )
        db.session.add(dup_grade)
        with self.assertRaises(IntegrityError):
            db.session.flush()
        db.session.rollback()

        # 9. Duplicate display_order within the same run
        dup_order = ResultComputationRunGradingBand(
            computation_run_id=run1.id, grade="B", min_score=60, max_score=69, remark="Dup Order", display_order=1
        )
        db.session.add(dup_order)
        with self.assertRaises(IntegrityError):
            db.session.flush()
        db.session.rollback()

        # 10. Same grade and display_order allowed across different runs
        snap_run2 = ResultComputationRunGradingBand(
            computation_run_id=run2.id,
            source_grading_band_id=band.id,
            grade="A",
            min_score=70,
            max_score=100,
            remark="Excellent",
            display_order=1,
        )
        db.session.add(snap_run2)
        db.session.commit()

        # ORM immutability guard blocks modification and direct deletion of snapshot
        snap_loaded = db.session.get(ResultComputationRunGradingBand, snap.id)
        snap_loaded.remark = "Tampered"
        with self.assertRaises(ValueError):
            db.session.flush()
        db.session.rollback()

        snap_loaded = db.session.get(ResultComputationRunGradingBand, snap.id)
        db.session.delete(snap_loaded)
        with self.assertRaises(ValueError):
            db.session.flush()
        db.session.rollback()

        # 11. source_grading_band_id becomes NULL when original live band is deleted
        band_id = band.id
        snap_id = snap.id
        live_band = db.session.get(ResultGradingBand, band_id)
        db.session.delete(live_band)
        db.session.commit()
        db.session.expire_all()
        preserved_snap = db.session.get(ResultComputationRunGradingBand, snap_id)
        self.assertIsNotNone(preserved_snap)
        self.assertIsNone(preserved_snap.source_grading_band_id)
        self.assertEqual(preserved_snap.grade, "A")
        self.assertEqual(preserved_snap.min_score, 70)
        self.assertEqual(preserved_snap.max_score, 100)

        # 12. Snapshot deletion when parent run is explicitly deleted (CASCADE)
        run1_obj = db.session.get(ResultComputationRun, run1.id)
        _ = run1_obj.grading_bands  # also exercise loaded-collection cascade path
        db.session.delete(run1_obj)
        db.session.commit()
        self.assertIsNone(db.session.get(ResultComputationRunGradingBand, snap_id))
        self.assertIsNotNone(db.session.get(ResultComputationRunGradingBand, snap_run2.id))

    # =========================================================================
    # B. COMPUTATION TESTS
    # =========================================================================

    def test_b01_to_b11_computation_snapshots_atomicity_and_recompute(self):
        ctx = self._create_school_context("compute")
        other_ctx = self._create_school_context("compute_other", with_scores=False)

        bands_payload = [
            {"grade": "A1", "min_score": 75, "max_score": 100, "remark": "Distinction", "display_order": 1},
            {"grade": "B2", "min_score": 60, "max_score": 74, "remark": "Upper Credit", "display_order": 2},
            {"grade": "F9", "min_score": 0, "max_score": 59, "remark": "Fail", "display_order": 3},
        ]
        _, created_bands = ResultConfigurationService.create_initial_configuration(
            calling_user=ctx["principal"],
            school_id=ctx["school"].id,
            bands=bands_payload,
            ca_weight=40,
            exam_weight=60,
        )

        # 5. Cross-school source grading bands are rejected
        foreign_band = ResultGradingBand(
            school_id=other_ctx["school"].id,
            grade="EXT",
            min_score=0,
            max_score=100,
            remark="External",
            display_order=1,
        )
        db.session.add(foreign_band)
        db.session.commit()

        orig_query = db.session.query

        def _inject_foreign_band(*entities, **kwargs):
            if len(entities) == 1 and entities[0] is ResultGradingBand:
                mock_q = unittest.mock.MagicMock()
                mock_q.filter.return_value.order_by.return_value.populate_existing.return_value.all.return_value = [
                    foreign_band
                ]
                return mock_q
            return orig_query(*entities, **kwargs)

        with patch.object(db.session, "query", side_effect=_inject_foreign_band):
            with self.assertRaisesRegex(ValueError, "does not belong to the target school"):
                ResultComputationService.compute_results(
                    calling_user=ctx["principal"],
                    school_id=ctx["school"].id,
                    academic_session_id=ctx["session"].id,
                    academic_term_id=ctx["term"].id,
                    school_class_id=ctx["school_class"].id,
                )
        self.assertEqual(ResultComputationRun.query.filter_by(school_id=ctx["school"].id).count(), 0)

        # 8. Failure after snapshot insertion rolls back the run and all snapshots
        with patch("app.services.result.result_computation_service.StudentTermResult", side_effect=RuntimeError("boom")):
            with self.assertRaisesRegex(ValueError, "boom"):
                ResultComputationService.compute_results(
                    calling_user=ctx["principal"],
                    school_id=ctx["school"].id,
                    academic_session_id=ctx["session"].id,
                    academic_term_id=ctx["term"].id,
                    school_class_id=ctx["school_class"].id,
                )
        self.assertEqual(ResultComputationRun.query.filter_by(school_id=ctx["school"].id).count(), 0)
        self.assertEqual(
            ResultComputationRunGradingBand.query.join(ResultComputationRun)
            .filter(ResultComputationRun.school_id == ctx["school"].id)
            .count(),
            0,
        )

        # 6. Run cannot commit without snapshots
        orig_query = db.session.query

        def _empty_bands_query(*entities, **kwargs):
            if len(entities) == 1 and entities[0] is ResultGradingBand:
                mock_q = unittest.mock.MagicMock()
                mock_q.filter.return_value.order_by.return_value.populate_existing.return_value.all.return_value = []
                return mock_q
            return orig_query(*entities, **kwargs)

        with patch.object(db.session, "query", side_effect=_empty_bands_query):
            with self.assertRaisesRegex(ValueError, "No grading bands"):
                ResultComputationService.compute_results(
                    calling_user=ctx["principal"],
                    school_id=ctx["school"].id,
                    academic_session_id=ctx["session"].id,
                    academic_term_id=ctx["term"].id,
                    school_class_id=ctx["school_class"].id,
                )
        self.assertEqual(ResultComputationRun.query.filter_by(school_id=ctx["school"].id).count(), 0)

        # 1-4, 7, 9. Valid computation snapshots every band atomically with exact values & ordering
        run1 = ResultComputationService.compute_results(
            calling_user=ctx["principal"],
            school_id=ctx["school"].id,
            academic_session_id=ctx["session"].id,
            academic_term_id=ctx["term"].id,
            school_class_id=ctx["school_class"].id,
        )
        snaps1 = (
            ResultComputationRunGradingBand.query.filter_by(computation_run_id=run1.id)
            .order_by(
                ResultComputationRunGradingBand.display_order.asc(),
                ResultComputationRunGradingBand.id.asc(),
            )
            .all()
        )
        self.assertEqual(len(snaps1), 3)
        self.assertEqual(
            [(s.grade, s.min_score, s.max_score, s.remark, s.display_order, s.source_grading_band_id) for s in snaps1],
            [(b.grade, b.min_score, b.max_score, b.remark, b.display_order, b.id) for b in created_bands],
        )
        _, run1_results = ResultComputationService.get_run_results(ctx["principal"], run1.id)
        tr1, srs1 = run1_results[0]
        self.assertEqual(tr1.total_score, 80)
        self.assertEqual(tr1.average_score, Decimal("80.00"))
        self.assertEqual(srs1[0].grade, "A1")
        self.assertEqual(srs1[0].remark, "Distinction")
        self.assertEqual((srs1[0].ca_weight, srs1[0].exam_weight), (40, 60))

        # 10-11. Unlocking, updating grading scale, and recomputing creates new snapshots without changing run1
        ResultComputationService.unlock_run(ctx["principal"], run1.id, unlock_reason="Adjust scale")
        ResultConfigurationService.update_grading_band(
            calling_user=ctx["principal"],
            band_id=created_bands[0].id,
            grade="A+",
            min_score=85,
            remark="Outstanding",
        )
        ResultConfigurationService.create_grading_band(
            calling_user=ctx["principal"],
            school_id=ctx["school"].id,
            grade="B1",
            min_score=75,
            max_score=84,
            remark="Very Good",
            display_order=2,
        )

        run2 = ResultComputationService.compute_results(
            calling_user=ctx["principal"],
            school_id=ctx["school"].id,
            academic_session_id=ctx["session"].id,
            academic_term_id=ctx["term"].id,
            school_class_id=ctx["school_class"].id,
        )
        self.assertNotEqual(run2.id, run1.id)
        snaps1_after = (
            ResultComputationRunGradingBand.query.filter_by(computation_run_id=run1.id)
            .order_by(ResultComputationRunGradingBand.display_order.asc())
            .all()
        )
        snaps2 = (
            ResultComputationRunGradingBand.query.filter_by(computation_run_id=run2.id)
            .order_by(ResultComputationRunGradingBand.display_order.asc())
            .all()
        )
        self.assertEqual([(s.grade, s.min_score, s.max_score) for s in snaps1_after], [("A1", 75, 100), ("B2", 60, 74), ("F9", 0, 59)])
        self.assertEqual([(s.grade, s.min_score, s.max_score) for s in snaps2], [("A+", 85, 100), ("B1", 75, 84), ("B2", 60, 74), ("F9", 0, 59)])

    # =========================================================================
    # C. HISTORICAL REPORT TESTS
    # =========================================================================

    def test_c01_to_c09_historical_report_cards_and_missing_snapshot_failure(self):
        ctx = self._create_school_context("report")
        _, live_bands = ResultConfigurationService.create_initial_configuration(
            calling_user=ctx["principal"],
            school_id=ctx["school"].id,
            bands=[
                {"grade": "A", "min_score": 70, "max_score": 100, "remark": "Original Distinction", "display_order": 1},
                {"grade": "C", "min_score": 50, "max_score": 69, "remark": "Original Credit", "display_order": 2},
                {"grade": "F", "min_score": 0, "max_score": 49, "remark": "Original Fail", "display_order": 3},
            ],
            ca_weight=40,
            exam_weight=60,
        )
        run1 = ResultComputationService.compute_results(
            calling_user=ctx["principal"],
            school_id=ctx["school"].id,
            academic_session_id=ctx["session"].id,
            academic_term_id=ctx["term"].id,
            school_class_id=ctx["school_class"].id,
        )
        run1 = ResultComputationService.publish_run(ctx["principal"], run1.id)

        # Edit live band A, delete live band C, and add a new live band D
        ResultConfigurationService.update_grading_band(
            calling_user=ctx["principal"],
            band_id=live_bands[0].id,
            grade="A*",
            min_score=90,
            remark="Mutated Future Distinction",
        )
        ResultConfigurationService.remove_grading_band(
            calling_user=ctx["principal"],
            band_id=live_bands[1].id,
        )
        ResultConfigurationService.create_grading_band(
            calling_user=ctx["principal"],
            school_id=ctx["school"].id,
            grade="D",
            min_score=50,
            max_score=89,
            remark="New Future Band",
            display_order=2,
        )

        # 1-4, 6-7. Redeem scratch card & download report card: historical grading_scale & subject grades unchanged
        card, pin = self._issue_scratch_card(ctx)
        redeemed = PublicResultService.redeem_scratch_card(
            school_id=ctx["school"].id,
            academic_term_id=ctx["term"].id,
            school_class_id=ctx["school_class"].id,
            registration_number=ctx["student"].registration_number,
            pin=pin,
        )
        report_card = redeemed["report_card"]
        self.assertEqual(
            report_card["grading_scale"],
            [
                {"grade": "A", "min_score": 70, "max_score": 100, "remark": "Original Distinction"},
                {"grade": "C", "min_score": 50, "max_score": 69, "remark": "Original Credit"},
                {"grade": "F", "min_score": 0, "max_score": 49, "remark": "Original Fail"},
            ],
        )
        self.assertEqual(report_card["subjects"][0]["grade"], "A")
        self.assertEqual(report_card["subjects"][0]["remark"], "Original Distinction")

        # 6. PDF generation succeeds and renders historical ranges/remarks without DB lookup
        pdf_bytes = ReportCardPdfService.generate_report_card_pdf(report_card)
        self.assertTrue(pdf_bytes.startswith(b"%PDF"))

        # 5. New computation on Term 2 uses the new grading scale while Term 1 stays historical
        term2 = AcademicTerm(
            academic_session_id=ctx["session"].id,
            name="Second Term",
            term_number=2,
            start_date=date(2027, 1, 10),
            end_date=date(2027, 4, 10),
            is_active=False,
        )
        class2 = SchoolClass(school_id=ctx["school"].id, academic_session_id=ctx["session"].id, level="JSS 1", arm="B")
        db.session.add_all([term2, class2])
        db.session.flush()
        off2 = ClassSubjectOffering(school_class_id=class2.id, subject_id=ctx["subject"].id, academic_term_id=term2.id, is_active=True, display_order=1)
        db.session.add(off2)
        db.session.flush()
        student2 = Student(
            school_id=ctx["school"].id,
            registration_number=f"REG2-{ctx['school'].id}",
            first_name="Bola",
            surname="Ade",
            date_of_birth=date(2012, 6, 1),
            gender="Male",
            is_active=True,
        )
        db.session.add(student2)
        db.session.flush()
        enr2 = StudentEnrollment(student_id=student2.id, academic_session_id=ctx["session"].id, status="active", enrollment_date=date(2026, 9, 1))
        db.session.add(enr2)
        db.session.flush()
        plc2 = StudentTermPlacement(student_enrollment_id=enr2.id, academic_term_id=term2.id, school_class_id=class2.id, placement_date=date(2026, 9, 1), is_current=True)
        db.session.add(plc2)
        db.session.flush()
        db.session.add(StudentSubjectScore(class_subject_offering_id=off2.id, student_id=student2.id, ca_score=32, exam_score=48, entered_by=ctx["teacher"].id))
        db.session.commit()

        run2 = ResultComputationService.compute_results(ctx["principal"], ctx["school"].id, ctx["session"].id, term2.id, class2.id)
        run2 = ResultComputationService.publish_run(ctx["principal"], run2.id)
        card2 = ScratchCard(
            school_id=ctx["school"].id,
            student_id=student2.id,
            school_class_id=class2.id,
            academic_session_id=ctx["session"].id,
            academic_term_id=term2.id,
            pin="222233334444",
            pin_fingerprint=ScratchCardService.generate_pin_fingerprint("222233334444"),
            status=ScratchCard.STATUS_ACTIVE,
            created_by=ctx["principal"].id,
        )
        db.session.add(card2)
        db.session.commit()
        redeemed2 = PublicResultService.redeem_scratch_card(
            school_id=ctx["school"].id,
            academic_term_id=term2.id,
            school_class_id=class2.id,
            registration_number=student2.registration_number,
            pin="222233334444",
        )
        self.assertEqual(
            [b["grade"] for b in redeemed2["report_card"]["grading_scale"]],
            ["A*", "D", "F"],
        )
        self.assertEqual(redeemed2["report_card"]["subjects"][0]["grade"], "D")

        # 8-9. A run without snapshots raises an integrity error and NEVER falls back to ResultGradingBand
        db.session.query(ResultComputationRunGradingBand).filter_by(
            computation_run_id=run1.id
        ).delete(synchronize_session=False)
        db.session.commit()

        token_ctx = redeemed["token_context"]
        with self.assertRaises(RuntimeError):
            PublicResultService.get_report_card_for_download(
                school_id=token_ctx["school_id"],
                student_id=token_ctx["student_id"],
                school_class_id=token_ctx["school_class_id"],
                academic_session_id=token_ctx["academic_session_id"],
                academic_term_id=token_ctx["academic_term_id"],
                student_term_result_id=token_ctx["student_term_result_id"],
                scratch_card_id=token_ctx["scratch_card_id"],
            )

    # =========================================================================
    # D. SCHOOL DELETION TESTS
    # =========================================================================

    def test_d01_to_d04_school_deletion_snapshot_cleanup_and_cross_school_rejection(self):
        # 1. Valid snapshot records cleaned up in correct sequence without touching other school
        ctx_tgt = self._create_school_context("del_tgt")
        ctx_oth = self._create_school_context("del_oth")

        for c in (ctx_tgt, ctx_oth):
            ResultConfigurationService.create_initial_configuration(
                calling_user=c["principal"],
                school_id=c["school"].id,
                bands=[
                    {"grade": "A", "min_score": 70, "max_score": 100, "remark": "High", "display_order": 1},
                    {"grade": "F", "min_score": 0, "max_score": 69, "remark": "Low", "display_order": 2},
                ],
            )
            ResultComputationService.compute_results(
                calling_user=c["principal"],
                school_id=c["school"].id,
                academic_session_id=c["session"].id,
                academic_term_id=c["term"].id,
                school_class_id=c["school_class"].id,
            )

        tgt_school_id = ctx_tgt["school"].id
        tgt_school_name = ctx_tgt["school"].name
        oth_school_id = ctx_oth["school"].id
        oth_school_name = ctx_oth["school"].name

        res = SchoolService.delete_school(
            self.super_admin, tgt_school_id, tgt_school_name
        )
        self.assertTrue(res["deleted"])
        self.assertIsNone(db.session.get(School, tgt_school_id))
        # Other school's snapshots remain intact
        oth_run = ResultComputationRun.query.filter_by(school_id=oth_school_id).first()
        self.assertEqual(
            ResultComputationRunGradingBand.query.filter_by(computation_run_id=oth_run.id).count(),
            2,
        )

        # 2. Target school's snapshot referencing another school's grading band is rejected
        ctx_bad = self._create_school_context("del_bad")
        bad_school_id = ctx_bad["school"].id
        bad_school_name = ctx_bad["school"].name
        ResultConfigurationService.create_initial_configuration(
            calling_user=ctx_bad["principal"],
            school_id=bad_school_id,
            bands=[{"grade": "A", "min_score": 0, "max_score": 100, "remark": "All", "display_order": 1}],
        )
        bad_run = ResultComputationService.compute_results(
            calling_user=ctx_bad["principal"],
            school_id=bad_school_id,
            academic_session_id=ctx_bad["session"].id,
            academic_term_id=ctx_bad["term"].id,
            school_class_id=ctx_bad["school_class"].id,
        )
        oth_band = ResultGradingBand.query.filter_by(school_id=oth_school_id).first()
        corrupt_snap = ResultComputationRunGradingBand(
            computation_run_id=bad_run.id,
            source_grading_band_id=oth_band.id,
            grade="X",
            min_score=0,
            max_score=0,
            remark="Corrupt",
            display_order=2,
        )
        db.session.add(corrupt_snap)
        db.session.commit()

        with self.assertRaisesRegex(ValueError, "Data integrity error: ResultComputationRunGradingBand"):
            SchoolService.delete_school(self.super_admin, bad_school_id, bad_school_name)
        db.session.query(ResultComputationRunGradingBand).filter_by(id=corrupt_snap.id).delete(
            synchronize_session=False
        )
        db.session.commit()
        db.session.expire_all()

        # 3. External school's run snapshot referencing target school's grading band is rejected
        tgt_band = ResultGradingBand.query.filter_by(school_id=bad_school_id).first()
        ext_corrupt = ResultComputationRunGradingBand(
            computation_run_id=oth_run.id,
            source_grading_band_id=tgt_band.id,
            grade="Y",
            min_score=0,
            max_score=0,
            remark="Ext Corrupt",
            display_order=3,
        )
        db.session.add(ext_corrupt)
        db.session.commit()

        with self.assertRaisesRegex(ValueError, "Data integrity error: ResultComputationRunGradingBand"):
            SchoolService.delete_school(self.super_admin, bad_school_id, bad_school_name)
        db.session.query(ResultComputationRunGradingBand).filter_by(id=ext_corrupt.id).delete(
            synchronize_session=False
        )
        db.session.commit()

        # Clean up both remaining schools safely
        SchoolService.delete_school(self.super_admin, bad_school_id, bad_school_name)
        SchoolService.delete_school(self.super_admin, oth_school_id, oth_school_name)

    # =========================================================================
    # E. IMMUTABILITY AND SOURCE-BAND DELETION INTERACTION TESTS (A–I)
    # =========================================================================

    def test_e01_to_e09_immutability_and_source_band_deletion_interaction(self):
        ctx = self._create_school_context("imm_src", with_scores=False)
        band_a = ResultGradingBand(
            school_id=ctx["school"].id,
            grade="A",
            min_score=70,
            max_score=100,
            remark="Excellent",
            display_order=1,
        )
        band_b = ResultGradingBand(
            school_id=ctx["school"].id,
            grade="B",
            min_score=50,
            max_score=69,
            remark="Credit",
            display_order=2,
        )
        db.session.add_all([band_a, band_b])
        db.session.flush()

        run = ResultComputationRun(
            school_id=ctx["school"].id,
            academic_session_id=ctx["session"].id,
            academic_term_id=ctx["term"].id,
            school_class_id=ctx["school_class"].id,
            computation_version=1,
            status=ResultComputationRun.STATUS_COMPUTED,
            is_active=True,
            divisor=1,
            student_count=1,
            computed_by=ctx["principal"].id,
        )
        db.session.add(run)
        db.session.flush()

        other_run = ResultComputationRun(
            school_id=ctx["school"].id,
            academic_session_id=ctx["session"].id,
            academic_term_id=ctx["term"].id,
            school_class_id=ctx["school_class"].id,
            computation_version=2,
            status=ResultComputationRun.STATUS_UNLOCKED,
            is_active=False,
            divisor=1,
            student_count=1,
            computed_by=ctx["principal"].id,
        )
        db.session.add(other_run)
        db.session.flush()

        orig_created_at = datetime(2026, 9, 15, 10, 0, tzinfo=timezone.utc)
        snap = ResultComputationRunGradingBand(
            computation_run_id=run.id,
            source_grading_band_id=band_a.id,
            grade="A",
            min_score=70,
            max_score=100,
            remark="Excellent",
            display_order=1,
            created_at=orig_created_at,
        )
        db.session.add(snap)
        db.session.commit()
        snap_id = snap.id
        band_a_id = band_a.id
        band_b_id = band_b.id

        # A. Editing an existing snapshot (computation_run_id, created_at) is rejected
        for field, val in (
            ("computation_run_id", other_run.id),
            ("created_at", datetime(2027, 1, 1, tzinfo=timezone.utc)),
        ):
            s = db.session.get(ResultComputationRunGradingBand, snap_id)
            setattr(s, field, val)
            with self.assertRaisesRegex(ValueError, "immutable"):
                db.session.flush()
            db.session.rollback()

        # B. Changing grade or score boundaries (min_score, max_score) is rejected
        for field, val in (("grade", "A*"), ("min_score", 75), ("max_score", 95)):
            s = db.session.get(ResultComputationRunGradingBand, snap_id)
            setattr(s, field, val)
            with self.assertRaisesRegex(ValueError, "immutable"):
                db.session.flush()
            db.session.rollback()

        # C. Changing remark or display_order is rejected
        for field, val in (("remark", "Modified"), ("display_order", 5)):
            s = db.session.get(ResultComputationRunGradingBand, snap_id)
            setattr(s, field, val)
            with self.assertRaisesRegex(ValueError, "immutable"):
                db.session.flush()
            db.session.rollback()

        # D. Arbitrarily changing source_grading_band_id / source_grading_band is rejected
        for bad_src in (None, band_b_id):
            s = db.session.get(ResultComputationRunGradingBand, snap_id)
            s.source_grading_band_id = bad_src
            with self.assertRaisesRegex(ValueError, "source_grading_band_id is immutable"):
                db.session.flush()
            db.session.rollback()

        s = db.session.get(ResultComputationRunGradingBand, snap_id)
        _ = s.source_grading_band
        s.source_grading_band = None
        with self.assertRaisesRegex(ValueError, "immutable"):
            db.session.flush()
        db.session.rollback()

        # H. Deleting a snapshot directly is rejected
        s = db.session.get(ResultComputationRunGradingBand, snap_id)
        db.session.delete(s)
        with self.assertRaisesRegex(ValueError, "cannot be deleted directly"):
            db.session.flush()
        db.session.rollback()

        # E, F, G. Deleting the original ResultGradingBand succeeds even when snapshot & relationship are loaded,
        # leaving historical snapshot fields intact and setting source_grading_band_id to NULL
        s = db.session.get(ResultComputationRunGradingBand, snap_id)
        loaded_band_a = s.source_grading_band
        self.assertIsNotNone(loaded_band_a)
        db.session.delete(loaded_band_a)
        db.session.commit()
        db.session.expire_all()

        after_delete = db.session.get(ResultComputationRunGradingBand, snap_id)
        self.assertIsNotNone(after_delete)
        self.assertIsNone(after_delete.source_grading_band_id)
        self.assertEqual(after_delete.computation_run_id, run.id)
        self.assertEqual(after_delete.grade, "A")
        self.assertEqual(after_delete.min_score, 70)
        self.assertEqual(after_delete.max_score, 100)
        self.assertEqual(after_delete.remark, "Excellent")
        self.assertEqual(after_delete.display_order, 1)

        # Attempting to re-point source_grading_band_id from NULL to band_b later is also rejected
        after_delete.source_grading_band_id = band_b_id
        with self.assertRaisesRegex(ValueError, "source_grading_band_id is immutable"):
            db.session.flush()
        db.session.rollback()

        # Also verify legitimate ORM SET NULL transition when source_grading_band_id is cleared
        # alongside genuine ResultGradingBand deletion in the same flush
        snap2 = ResultComputationRunGradingBand(
            computation_run_id=other_run.id,
            source_grading_band_id=band_b_id,
            grade="B",
            min_score=50,
            max_score=69,
            remark="Credit",
            display_order=1,
        )
        db.session.add(snap2)
        db.session.commit()
        snap2_id = snap2.id

        snap2_loaded = db.session.get(ResultComputationRunGradingBand, snap2_id)
        band_b_loaded = db.session.get(ResultGradingBand, band_b_id)
        snap2_loaded.source_grading_band_id = None
        db.session.delete(band_b_loaded)
        db.session.commit()
        self.assertIsNone(db.session.get(ResultGradingBand, band_b_id))
        self.assertIsNone(db.session.get(ResultComputationRunGradingBand, snap2_id).source_grading_band_id)

        # I. Deleting a parent ResultComputationRun succeeds and cascades to its snapshots only
        run_obj = db.session.get(ResultComputationRun, run.id)
        _ = run_obj.grading_bands
        db.session.delete(run_obj)
        db.session.commit()
        self.assertIsNone(db.session.get(ResultComputationRunGradingBand, snap_id))
        self.assertIsNotNone(db.session.get(ResultComputationRunGradingBand, snap2_id))


    # =========================================================================
    # F. COMPUTATION FLUSH & PUBLICATION INTEGRITY GUARD TESTS (A-H)
    # =========================================================================

    def test_f01_to_f08_flush_and_publish_snapshot_integrity(self):
        ctx = self._create_school_context("pub_guard")
        bands_payload = [
            {"grade": "A", "min_score": 70, "max_score": 100, "remark": "Distinction", "display_order": 1},
            {"grade": "C", "min_score": 50, "max_score": 69, "remark": "Credit", "display_order": 2},
            {"grade": "F", "min_score": 0, "max_score": 49, "remark": "Fail", "display_order": 3},
        ]
        ResultConfigurationService.create_initial_configuration(
            calling_user=ctx["principal"],
            school_id=ctx["school"].id,
            bands=bands_payload,
        )

        # C. Snapshot records are flushed/persisted in the current transaction BEFORE student results & commit
        pre_commit_snapshot_counts = []
        import app.services.result.result_computation_service as rcs_mod

        orig_term_result_cls = rcs_mod.StudentTermResult

        def _capture_before_term_result(*args, **kwargs):
            run_id_arg = kwargs.get("computation_run_id")
            pre_commit_snapshot_counts.append(
                ResultComputationRunGradingBand.query.filter_by(
                    computation_run_id=run_id_arg
                ).count()
            )
            return orig_term_result_cls(*args, **kwargs)

        with patch.object(rcs_mod, "StudentTermResult", side_effect=_capture_before_term_result):
            run = ResultComputationService.compute_results(
                calling_user=ctx["principal"],
                school_id=ctx["school"].id,
                academic_session_id=ctx["session"].id,
                academic_term_id=ctx["term"].id,
                school_class_id=ctx["school_class"].id,
            )

        # A, B, C. All 3 snapshots flushed before term result creation and match live bands at computation time
        self.assertEqual(pre_commit_snapshot_counts, [3])
        snaps = (
            ResultComputationRunGradingBand.query.filter_by(computation_run_id=run.id)
            .order_by(ResultComputationRunGradingBand.display_order.asc())
            .all()
        )
        self.assertEqual(
            [(s.grade, s.min_score, s.max_score, s.remark, s.display_order) for s in snaps],
            [("A", 70, 100, "Distinction", 1), ("C", 50, 69, "Credit", 2), ("F", 0, 49, "Fail", 3)],
        )

        # D. Computation failure after snapshot flush rolls back run, snapshots, and results together
        ResultComputationService.unlock_run(ctx["principal"], run.id, unlock_reason="Test rollback")
        runs_before_fail = ResultComputationRun.query.filter_by(school_id=ctx["school"].id).count()
        snaps_before_fail = (
            ResultComputationRunGradingBand.query.join(ResultComputationRun)
            .filter(ResultComputationRun.school_id == ctx["school"].id)
            .count()
        )
        results_before_fail = (
            StudentTermResult.query.join(ResultComputationRun)
            .filter(ResultComputationRun.school_id == ctx["school"].id)
            .count()
        )
        with patch.object(rcs_mod, "StudentSubjectResult", side_effect=RuntimeError("inject fail")):
            with self.assertRaisesRegex(ValueError, "inject fail"):
                ResultComputationService.compute_results(
                    calling_user=ctx["principal"],
                    school_id=ctx["school"].id,
                    academic_session_id=ctx["session"].id,
                    academic_term_id=ctx["term"].id,
                    school_class_id=ctx["school_class"].id,
                )
        self.assertEqual(ResultComputationRun.query.filter_by(school_id=ctx["school"].id).count(), runs_before_fail)
        self.assertEqual(
            ResultComputationRunGradingBand.query.join(ResultComputationRun)
            .filter(ResultComputationRun.school_id == ctx["school"].id)
            .count(),
            snaps_before_fail,
        )
        self.assertEqual(
            StudentTermResult.query.join(ResultComputationRun)
            .filter(ResultComputationRun.school_id == ctx["school"].id)
            .count(),
            results_before_fail,
        )

        # E & H. Create a clean COMPUTED run with snapshots and publish it without querying ResultGradingBand
        run_ok = ResultComputationService.compute_results(
            calling_user=ctx["principal"],
            school_id=ctx["school"].id,
            academic_session_id=ctx["session"].id,
            academic_term_id=ctx["term"].id,
            school_class_id=ctx["school_class"].id,
        )
        orig_query = db.session.query
        queried_entities = []

        def _spy_query(*entities, **kwargs):
            queried_entities.extend(entities)
            return orig_query(*entities, **kwargs)

        with patch.object(db.session, "query", side_effect=_spy_query):
            published = ResultComputationService.publish_run(ctx["principal"], run_ok.id)
        self.assertEqual(published.status, ResultComputationRun.STATUS_PUBLISHED)
        self.assertIsNotNone(published.published_at)
        self.assertEqual(published.published_by, ctx["principal"].id)
        self.assertFalse(
            any(ent is ResultGradingBand or getattr(ent, "class_", None) is ResultGradingBand for ent in queried_entities),
            "publish_run must not query live ResultGradingBand records",
        )

        # F, G, H. Run with 0 snapshots is rejected on publish, preserves audit fields, and never queries ResultGradingBand
        run_no_snap = ResultComputationRun(
            school_id=ctx["school"].id,
            academic_session_id=ctx["session"].id,
            academic_term_id=ctx["term"].id,
            school_class_id=ctx["school_class"].id,
            computation_version=99,
            status=ResultComputationRun.STATUS_COMPUTED,
            is_active=False,
            divisor=1,
            student_count=1,
            computed_by=ctx["principal"].id,
        )
        db.session.add(run_no_snap)
        db.session.flush()
        published.is_active = False
        run_no_snap.is_active = True
        db.session.commit()
        run_no_snap_id = run_no_snap.id

        queried_entities_fail = []

        def _spy_query_fail(*entities, **kwargs):
            queried_entities_fail.extend(entities)
            return orig_query(*entities, **kwargs)

        with patch.object(db.session, "query", side_effect=_spy_query_fail):
            with self.assertRaisesRegex(ValueError, "historical grading scale snapshot is missing"):
                ResultComputationService.publish_run(ctx["principal"], run_no_snap_id)

        run_after_fail = db.session.get(ResultComputationRun, run_no_snap_id)
        self.assertEqual(run_after_fail.status, ResultComputationRun.STATUS_COMPUTED)
        self.assertIsNone(run_after_fail.published_at)
        self.assertIsNone(run_after_fail.published_by)
        self.assertFalse(
            any(ent is ResultGradingBand or getattr(ent, "class_", None) is ResultGradingBand for ent in queried_entities_fail),
            "publish_run guard must never fall back to ResultGradingBand",
        )
