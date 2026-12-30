import unittest
from datetime import datetime, timedelta, timezone
from sqlalchemy import UniqueConstraint, create_engine, event, inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.school import School
from app.models.school_access_code import (
    SchoolAccessCode,
    SchoolAccessCodeRedemption,
    SchoolAccessCodeReservation,
)
from app.models.school_class import SchoolClass
from app.models.school_registration_application import SchoolRegistrationApplication
from app.models.student import Student
from app.models.subject import Subject
from app.models.user import User
from app.models.user_role import UserRole
from app.models.verification_code import VerificationCode


class TestSchoolAccessCodeModel(unittest.TestCase):
    """
    In-memory SQLite unit tests for SchoolAccessCode, SchoolAccessCodeReservation,
    SchoolAccessCodeRedemption, and strict School/Application constraints.
    """

    @classmethod
    def setUpClass(cls):
        cls.engine = create_engine("sqlite:///:memory:")

        @event.listens_for(cls.engine, "connect")
        def set_sqlite_pragma(dbapi_connection, connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

        tables = [
            User.__table__,
            SchoolAccessCode.__table__,
            School.__table__,
            VerificationCode.__table__,
            SchoolRegistrationApplication.__table__,
            SchoolAccessCodeReservation.__table__,
            SchoolAccessCodeRedemption.__table__,
            UserRole.__table__,
            AcademicSession.__table__,
            SchoolClass.__table__,
            Student.__table__,
            Subject.__table__,
        ]
        saved_indexes = {}
        saved_fk_rules = {}
        for table in tables:
            problematic = {
                idx
                for idx in table.indexes
                if any("FROM" in str(getattr(expr, "text", "")) for expr in getattr(idx, "expressions", []))
            }
            if problematic:
                saved_indexes[table] = problematic
                table.indexes.difference_update(problematic)
            for fk in table.foreign_key_constraints:
                if fk._create_rule is not None:
                    saved_fk_rules[fk] = fk._create_rule
                    fk._create_rule = None

        try:
            for t in tables:
                t.create(cls.engine)
        finally:
            for fk, rule in saved_fk_rules.items():
                fk._create_rule = rule
            for table, idxs in saved_indexes.items():
                table.indexes.update(idxs)

        cls.Session = sessionmaker(bind=cls.engine)

    def setUp(self):
        self.session = self.Session()

    def tearDown(self):
        self.session.rollback()
        self.session.close()

    def _make_issuer(self, email: str) -> User:
        u = User(full_name="Issuer Admin", email=email, password_hash="pw", is_active=True)
        self.session.add(u)
        self.session.flush()
        return u

    def _make_code(self, issuer: User, suffix: str, status=SchoolAccessCode.STATUS_ACTIVE) -> SchoolAccessCode:
        code = SchoolAccessCode(
            code_hash=f"hash_{suffix}".ljust(64, "0")[:64],
            issuer_id=issuer.id,
            status=status,
        )
        self.session.add(code)
        self.session.flush()
        return code

    def _make_vc(self, email: str) -> VerificationCode:
        vc = VerificationCode(
            email=email,
            code_hash="vc_hash",
            purpose="school_registration",
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=15),
            used_at=datetime.now(timezone.utc),
        )
        self.session.add(vc)
        self.session.flush()
        return vc

    def _make_app(self, code: SchoolAccessCode, vc: VerificationCode, suffix: str, status="PENDING") -> SchoolRegistrationApplication:
        now = datetime.now(timezone.utc)
        app = SchoolRegistrationApplication(
            school_name=f"School {suffix}",
            school_email=f"school_{suffix}@test.com",
            school_phone="08011112222",
            school_address="1 Street",
            applicant_name="Applicant",
            applicant_email=vc.email,
            applicant_phone="08033334444",
            access_code_id=code.id,
            verification_code_id=vc.id,
            principal_email_verified=True,
            principal_email_verified_at=now,
            status=status,
        )
        self.session.add(app)
        self.session.flush()
        return app

    def test_00_mapper_configuration_and_no_multi_use_columns(self):
        ac_cols = set(SchoolAccessCode.__table__.c.keys())
        self.assertNotIn("max_uses", ac_cols)
        self.assertNotIn("times_redeemed", ac_cols)
        self.assertNotIn("last_redeemed_at", ac_cols)
        self.assertNotIn("code_prefix", ac_cols)
        self.assertIn("code", ac_cols)
        self.assertIn("code_hash", ac_cols)
        self.assertIn("reserved_at", ac_cols)
        self.assertIn("redeemed_at", ac_cols)

        unique_names = {c.name for c in SchoolAccessCode.__table__.constraints if hasattr(c, "columns")}
        self.assertIn("uq_school_access_codes_code", unique_names)
        self.assertIn("uq_school_access_codes_code_hash", unique_names)

        school_mapper = inspect(School)
        self.assertIn("redemption", school_mapper.relationships)
        self.assertFalse(school_mapper.relationships["redemption"].uselist)
        self.assertEqual(school_mapper.relationships["redemption"].passive_deletes, "all")

    def test_01_database_check_constraints_for_single_use_states(self):
        table = SchoolAccessCode.__table__
        checks = {c.name: str(c.sqltext) for c in table.constraints if hasattr(c, "sqltext")}
        self.assertIn("ck_school_access_codes_status_valid", checks)
        for state in ("ACTIVE", "RESERVED", "REDEEMED", "REVOKED", "EXPIRED"):
            self.assertIn(state, checks["ck_school_access_codes_status_valid"])
        self.assertNotIn("EXHAUSTED", checks["ck_school_access_codes_status_valid"])

    def test_02_is_eligible_single_use_states(self):
        code = SchoolAccessCode(
            code="ACADEMIXHIVE-004821QZKM",
            code_hash="e" * 64,
            issuer_id=1,
            status=SchoolAccessCode.STATUS_ACTIVE,
            expires_at=datetime.now(timezone.utc) + timedelta(days=1),
        )
        self.assertTrue(code.is_eligible)

        for non_active in (
            SchoolAccessCode.STATUS_RESERVED,
            SchoolAccessCode.STATUS_REDEEMED,
            SchoolAccessCode.STATUS_REVOKED,
            SchoolAccessCode.STATUS_EXPIRED,
        ):
            code.status = non_active
            self.assertFalse(code.is_eligible)

        code.status = SchoolAccessCode.STATUS_ACTIVE
        code.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        self.assertFalse(code.is_eligible)

    def test_03_school_rejects_null_owner_null_code_and_mismatched_owner(self):
        issuer_a = self._make_issuer("issuer_a@test.com")
        issuer_b = self._make_issuer("issuer_b@test.com")
        code_a = self._make_code(issuer_a, "c03")

        # 1. Null owner_id
        s_null_owner = School(
            name="No Owner", email="noowner@test.com", phone="0801", address="A",
            owner_id=None, access_code_id=code_a.id,
        )
        self.session.add(s_null_owner)
        with self.assertRaises(IntegrityError):
            self.session.flush()
        self.session.rollback()

        issuer_a = self._make_issuer("issuer_a2@test.com")
        issuer_b = self._make_issuer("issuer_b2@test.com")
        code_a = self._make_code(issuer_a, "c03b")

        # 2. Null access_code_id
        s_null_code = School(
            name="No Code", email="nocode@test.com", phone="0801", address="A",
            owner_id=issuer_a.id, access_code_id=None,
        )
        self.session.add(s_null_code)
        with self.assertRaises(IntegrityError):
            self.session.flush()
        self.session.rollback()

        issuer_a = self._make_issuer("issuer_a3@test.com")
        issuer_b = self._make_issuer("issuer_b3@test.com")
        code_a = self._make_code(issuer_a, "c03c")

        # 3. Mismatched owner_id != code.issuer_id rejected by composite FK!
        s_mismatch = School(
            name="Mismatch Owner", email="mismatch@test.com", phone="0801", address="A",
            owner_id=issuer_b.id, access_code_id=code_a.id,
        )
        self.session.add(s_mismatch)
        with self.assertRaises(IntegrityError):
            self.session.flush()
        self.session.rollback()

    def test_04_reservation_partial_unique_index_and_redemption_uniqueness(self):
        issuer = self._make_issuer("res_issuer@test.com")
        code = self._make_code(issuer, "r04")
        vc1 = self._make_vc("app1@test.com")
        vc2 = self._make_vc("app2@test.com")
        app1 = self._make_app(code, vc1, "r1")
        app2 = self._make_app(code, vc2, "r2")

        res1 = SchoolAccessCodeReservation(
            access_code_id=code.id,
            application_id=app1.id,
            applicant_email=vc1.email,
            status=SchoolAccessCodeReservation.STATUS_ACTIVE,
        )
        self.session.add(res1)
        self.session.flush()

        # Second ACTIVE reservation for same access code fails at DB level
        res2 = SchoolAccessCodeReservation(
            access_code_id=code.id,
            application_id=app2.id,
            applicant_email=vc2.email,
            status=SchoolAccessCodeReservation.STATUS_ACTIVE,
        )
        self.session.add(res2)
        with self.assertRaises(IntegrityError):
            self.session.flush()
        self.session.rollback()

        # Converting res1 still blocks a second ACTIVE reservation for the same code
        issuer_c = self._make_issuer("res_issuer_c@test.com")
        code_c = self._make_code(issuer_c, "r04c")
        vc_c1 = self._make_vc("app_c1@test.com")
        vc_c2 = self._make_vc("app_c2@test.com")
        app_c1 = self._make_app(code_c, vc_c1, "rc1")
        app_c2 = self._make_app(code_c, vc_c2, "rc2")
        res_c1 = SchoolAccessCodeReservation(
            access_code_id=code_c.id,
            application_id=app_c1.id,
            applicant_email=vc_c1.email,
            status=SchoolAccessCodeReservation.STATUS_CONVERTED,
            converted_at=datetime.now(timezone.utc),
        )
        self.session.add(res_c1)
        self.session.flush()

        res_c2 = SchoolAccessCodeReservation(
            access_code_id=code_c.id,
            application_id=app_c2.id,
            applicant_email=vc_c2.email,
            status=SchoolAccessCodeReservation.STATUS_ACTIVE,
        )
        self.session.add(res_c2)
        with self.assertRaises(IntegrityError):
            self.session.flush()
        self.session.rollback()

        # Reservation with mismatched application.access_code_id is rejected by composite FK
        issuer_d = self._make_issuer("res_issuer_d@test.com")
        code_d1 = self._make_code(issuer_d, "r04d1")
        code_d2 = self._make_code(issuer_d, "r04d2")
        vc_d = self._make_vc("app_d@test.com")
        app_d = self._make_app(code_d1, vc_d, "rd1")
        res_mismatch = SchoolAccessCodeReservation(
            access_code_id=code_d2.id,
            application_id=app_d.id,
            applicant_email=vc_d.email,
            status=SchoolAccessCodeReservation.STATUS_ACTIVE,
        )
        self.session.add(res_mismatch)
        with self.assertRaises(IntegrityError):
            self.session.flush()
        self.session.rollback()

    def test_05_redemption_requires_application_and_enforces_one_per_code(self):
        issuer = self._make_issuer("red_issuer@test.com")
        code = self._make_code(issuer, "red05")
        vc1 = self._make_vc("p1@test.com")
        vc2 = self._make_vc("p2@test.com")
        now = datetime.now(timezone.utc)
        app1 = SchoolRegistrationApplication(
            school_name="School d1",
            school_email="school_d1@test.com",
            school_phone="08011112222",
            school_address="1 Street",
            applicant_name="Applicant",
            applicant_email=vc1.email,
            applicant_phone="08033334444",
            access_code_id=code.id,
            verification_code_id=vc1.id,
            principal_email_verified=True,
            principal_email_verified_at=now,
            status=SchoolRegistrationApplication.STATUS_PENDING,
        )
        self.session.add(app1)
        self.session.flush()
        sch1 = School(
            name="S1", email="s1@test.com", phone="0801", address="1",
            owner_id=issuer.id, access_code_id=code.id,
        )
        self.session.add(sch1)
        self.session.flush()

        # NULL application_id rejected
        r_null = SchoolAccessCodeRedemption(
            access_code_id=code.id, school_id=sch1.id, application_id=None,
            redeemed_by_applicant_email="p1@test.com",
        )
        self.session.add(r_null)
        with self.assertRaises(IntegrityError):
            self.session.flush()
        self.session.rollback()

        issuer = self._make_issuer("red_issuer2@test.com")
        code = self._make_code(issuer, "red05b")
        vc1 = self._make_vc("p1b@test.com")
        app1 = self._make_app(code, vc1, "d1b", status="PENDING")
        sch1 = School(
            name="S1b", email="s1b@test.com", phone="0801", address="1",
            owner_id=issuer.id, access_code_id=code.id,
        )
        self.session.add(sch1)
        self.session.flush()

        r1 = SchoolAccessCodeRedemption(
            access_code_id=code.id, school_id=sch1.id, application_id=app1.id,
            redeemed_by_applicant_email="p1b@test.com",
        )
        self.session.add(r1)
        self.session.flush()

        # Second school with same access code fails at schools.access_code_id unique constraint
        sch2 = School(
            name="S2b", email="s2b@test.com", phone="0802", address="2",
            owner_id=issuer.id, access_code_id=code.id,
        )
        self.session.add(sch2)
        with self.assertRaises(IntegrityError):
            self.session.flush()

    def test_06_application_verification_and_state_check_constraints(self):
        # principal_email_verified has no silent ORM default
        self.assertIsNone(SchoolRegistrationApplication.__table__.c.principal_email_verified.default)

        issuer = self._make_issuer("app_chk@test.com")
        code = self._make_code(issuer, "ac06")
        vc1 = self._make_vc("app_chk1@test.com")
        now = datetime.now(timezone.utc)

        # 1. Omitting principal_email_verified fails at DB level
        app_unverified = SchoolRegistrationApplication(
            school_name="Unverified",
            school_email="unv@test.com",
            school_phone="0801",
            school_address="A",
            applicant_name="P",
            applicant_email=vc1.email,
            applicant_phone="0802",
            access_code_id=code.id,
            verification_code_id=vc1.id,
            principal_email_verified_at=now,
            status=SchoolRegistrationApplication.STATUS_PENDING,
        )
        self.session.add(app_unverified)
        with self.assertRaises(IntegrityError):
            self.session.flush()
        self.session.rollback()

        # 2. principal_email_verified=False fails check constraint
        issuer = self._make_issuer("app_chk2@test.com")
        code = self._make_code(issuer, "ac06b")
        vc2 = self._make_vc("app_chk2b@test.com")
        app_false = SchoolRegistrationApplication(
            school_name="FalseVerified",
            school_email="fv@test.com",
            school_phone="0801",
            school_address="A",
            applicant_name="P",
            applicant_email=vc2.email,
            applicant_phone="0802",
            access_code_id=code.id,
            verification_code_id=vc2.id,
            principal_email_verified=False,
            principal_email_verified_at=now,
            status=SchoolRegistrationApplication.STATUS_PENDING,
        )
        self.session.add(app_false)
        with self.assertRaises(IntegrityError):
            self.session.flush()
        self.session.rollback()

        # 3. PENDING application cannot carry provisioned school or reviewer metadata
        issuer = self._make_issuer("app_chk3@test.com")
        code = self._make_code(issuer, "ac06c")
        vc3 = self._make_vc("app_chk3b@test.com")
        app_bad_pending = SchoolRegistrationApplication(
            school_name="BadPending",
            school_email="bp@test.com",
            school_phone="0801",
            school_address="A",
            applicant_name="P",
            applicant_email=vc3.email,
            applicant_phone="0802",
            access_code_id=code.id,
            verification_code_id=vc3.id,
            principal_email_verified=True,
            principal_email_verified_at=now,
            status=SchoolRegistrationApplication.STATUS_PENDING,
            reviewed_by_user_id=issuer.id,
            reviewed_at=now,
        )
        self.session.add(app_bad_pending)
        with self.assertRaises(IntegrityError):
            self.session.flush()
        self.session.rollback()

        # 4. APPROVED application cannot carry rejection_reason, omit provisioned refs, or lack reviewer metadata
        issuer = self._make_issuer("app_chk4@test.com")
        code = self._make_code(issuer, "ac06d")
        vc4 = self._make_vc("app_chk4b@test.com")
        sch4 = School(
            name="Sch4", email="sch4@test.com", phone="0801", address="A",
            owner_id=issuer.id, access_code_id=code.id,
        )
        self.session.add(sch4)
        self.session.flush()
        principal4 = User(school_id=sch4.id, full_name="P4", email="p4_chk@test.com", password_hash="pw", is_active=True)
        self.session.add(principal4)
        self.session.flush()

        for bad_kwargs in (
            {
                "status": SchoolRegistrationApplication.STATUS_APPROVED,
                "created_school_id": sch4.id,
                "created_principal_id": principal4.id,
                "reviewed_by_user_id": issuer.id,
                "reviewed_at": now,
                "rejection_reason": "Should not be allowed",
            },
            {
                "status": SchoolRegistrationApplication.STATUS_APPROVED,
                "created_school_id": None,
                "created_principal_id": principal4.id,
                "reviewed_by_user_id": issuer.id,
                "reviewed_at": now,
            },
            {
                "status": SchoolRegistrationApplication.STATUS_APPROVED,
                "created_school_id": sch4.id,
                "created_principal_id": None,
                "reviewed_by_user_id": issuer.id,
                "reviewed_at": now,
            },
            {
                "status": SchoolRegistrationApplication.STATUS_APPROVED,
                "created_school_id": sch4.id,
                "created_principal_id": principal4.id,
                "reviewed_by_user_id": None,
                "reviewed_at": None,
            },
            {
                "status": SchoolRegistrationApplication.STATUS_PENDING,
                "created_school_id": sch4.id,
                "created_principal_id": None,
            },
            {
                "status": SchoolRegistrationApplication.STATUS_REJECTED,
                "reviewed_by_user_id": issuer.id,
                "reviewed_at": now,
                "rejection_reason": None,
            },
            {
                "status": SchoolRegistrationApplication.STATUS_REJECTED,
                "reviewed_by_user_id": issuer.id,
                "reviewed_at": now,
                "rejection_reason": "   ",
            },
            {
                "status": SchoolRegistrationApplication.STATUS_REJECTED,
                "reviewed_by_user_id": issuer.id,
                "reviewed_at": now,
                "rejection_reason": "Valid reason",
                "created_school_id": sch4.id,
            },
            {
                "status": SchoolRegistrationApplication.STATUS_REJECTED,
                "reviewed_by_user_id": None,
                "reviewed_at": now,
                "rejection_reason": "Missing reviewer",
            },
        ):
            app_invalid = SchoolRegistrationApplication(
                school_name="BadApp",
                school_email="badapp_chk@test.com",
                school_phone="0801",
                school_address="A",
                applicant_name="P",
                applicant_email=vc4.email,
                applicant_phone="0802",
                access_code_id=code.id,
                verification_code_id=vc4.id,
                principal_email_verified=True,
                principal_email_verified_at=now,
                **bad_kwargs,
            )
            self.session.add(app_invalid)
            with self.assertRaises(IntegrityError):
                self.session.flush()
            self.session.rollback()

    def test_07_reservation_terminal_timestamp_constraints(self):
        now = datetime.now(timezone.utc)

        # 1. RELEASED without released_at -> rejected
        issuer1 = self._make_issuer("res_ts_issuer1@test.com")
        code_rel_bad = self._make_code(issuer1, "rt01")
        vc_rel_bad = self._make_vc("rt01@test.com")
        app_rel_bad = self._make_app(code_rel_bad, vc_rel_bad, "rt01")
        self.session.add(
            SchoolAccessCodeReservation(
                access_code_id=code_rel_bad.id,
                application_id=app_rel_bad.id,
                applicant_email=vc_rel_bad.email,
                status=SchoolAccessCodeReservation.STATUS_RELEASED,
                released_at=None,
            )
        )
        with self.assertRaises(IntegrityError):
            self.session.flush()
        self.session.rollback()

        # 2. RELEASED with released_at -> accepted
        issuer2 = self._make_issuer("res_ts_issuer2@test.com")
        code_rel_ok = self._make_code(issuer2, "rt02")
        vc_rel_ok = self._make_vc("rt02@test.com")
        app_rel_ok = self._make_app(code_rel_ok, vc_rel_ok, "rt02")
        res_rel_ok = SchoolAccessCodeReservation(
            access_code_id=code_rel_ok.id,
            application_id=app_rel_ok.id,
            applicant_email=vc_rel_ok.email,
            status=SchoolAccessCodeReservation.STATUS_RELEASED,
            released_at=now,
        )
        self.session.add(res_rel_ok)
        self.session.flush()
        self.assertEqual(res_rel_ok.status, SchoolAccessCodeReservation.STATUS_RELEASED)

        # 3. CONVERTED without converted_at -> rejected
        code_conv_bad = self._make_code(issuer2, "rt03")
        vc_conv_bad = self._make_vc("rt03@test.com")
        app_conv_bad = self._make_app(code_conv_bad, vc_conv_bad, "rt03")
        self.session.add(
            SchoolAccessCodeReservation(
                access_code_id=code_conv_bad.id,
                application_id=app_conv_bad.id,
                applicant_email=vc_conv_bad.email,
                status=SchoolAccessCodeReservation.STATUS_CONVERTED,
                converted_at=None,
            )
        )
        with self.assertRaises(IntegrityError):
            self.session.flush()
        self.session.rollback()

        # 4. CONVERTED with converted_at -> accepted
        issuer4 = self._make_issuer("res_ts_issuer4@test.com")
        code_conv_ok = self._make_code(issuer4, "rt04")
        vc_conv_ok = self._make_vc("rt04@test.com")
        app_conv_ok = self._make_app(code_conv_ok, vc_conv_ok, "rt04")
        res_conv_ok = SchoolAccessCodeReservation(
            access_code_id=code_conv_ok.id,
            application_id=app_conv_ok.id,
            applicant_email=vc_conv_ok.email,
            status=SchoolAccessCodeReservation.STATUS_CONVERTED,
            converted_at=now,
        )
        self.session.add(res_conv_ok)
        self.session.flush()
        self.assertEqual(res_conv_ok.status, SchoolAccessCodeReservation.STATUS_CONVERTED)

        # 5. ACTIVE with neither terminal timestamp -> accepted
        code_act_ok = self._make_code(issuer4, "rt05")
        vc_act_ok = self._make_vc("rt05@test.com")
        app_act_ok = self._make_app(code_act_ok, vc_act_ok, "rt05")
        res_act_ok = SchoolAccessCodeReservation(
            access_code_id=code_act_ok.id,
            application_id=app_act_ok.id,
            applicant_email=vc_act_ok.email,
            status=SchoolAccessCodeReservation.STATUS_ACTIVE,
        )
        self.session.add(res_act_ok)
        self.session.flush()
        self.assertIsNone(res_act_ok.released_at)
        self.assertIsNone(res_act_ok.converted_at)

        # 6. ACTIVE with either terminal timestamp -> rejected
        for bad_kwargs, suffix in (
            ({"released_at": now}, "rt06a"),
            ({"converted_at": now}, "rt06b"),
        ):
            issuer_bad = self._make_issuer(f"res_ts_{suffix}@test.com")
            code_act_bad = self._make_code(issuer_bad, suffix)
            vc_act_bad = self._make_vc(f"{suffix}@test.com")
            app_act_bad = self._make_app(code_act_bad, vc_act_bad, suffix)
            self.session.add(
                SchoolAccessCodeReservation(
                    access_code_id=code_act_bad.id,
                    application_id=app_act_bad.id,
                    applicant_email=vc_act_bad.email,
                    status=SchoolAccessCodeReservation.STATUS_ACTIVE,
                    **bad_kwargs,
                )
            )
            with self.assertRaises(IntegrityError):
                self.session.flush()
            self.session.rollback()


if __name__ == "__main__":
    unittest.main()
