import unittest
from datetime import datetime, timedelta, timezone
from sqlalchemy import create_engine, UniqueConstraint, CheckConstraint, event, inspect
from sqlalchemy.orm import sessionmaker
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models.school_access_code import SchoolAccessCode, SchoolAccessCodeRedemption
from app.models.school import School
from app.models.user import User
from app.models.school_registration_application import SchoolRegistrationApplication
from app.models.verification_code import VerificationCode
from app.models.user_role import UserRole
from app.models.academic_session import AcademicSession
from app.models.school_class import SchoolClass
from app.models.student import Student
from app.models.subject import Subject


class TestSchoolAccessCodeModel(unittest.TestCase):
    """
    Focused unit tests for SchoolAccessCode and SchoolAccessCodeRedemption models.
    Operates strictly in an in-memory SQLite database, guaranteeing zero mutations to persistent databases.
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
            SchoolRegistrationApplication.__table__,
            SchoolAccessCodeRedemption.__table__,
            VerificationCode.__table__,
            UserRole.__table__,
            AcademicSession.__table__,
            SchoolClass.__table__,
            Student.__table__,
            Subject.__table__,
        ]
        saved_indexes = {}
        for table in tables:
            problematic = {
                idx
                for idx in table.indexes
                if any("FROM" in str(getattr(expr, "text", "")) for expr in getattr(idx, "expressions", []))
            }
            if problematic:
                saved_indexes[table] = problematic
                table.indexes.difference_update(problematic)

        try:
            for t in tables:
                t.create(cls.engine)
        finally:
            for table, idxs in saved_indexes.items():
                table.indexes.update(idxs)

        cls.Session = sessionmaker(bind=cls.engine)

    def setUp(self):
        self.session = self.Session()

    def tearDown(self):
        self.session.rollback()
        self.session.close()

    def test_00_mapper_configuration_and_relationships_integrity(self):
        """Verifies all SQLAlchemy models and relationships initialize without mapper errors and cascade configs are correct."""
        school_mapper = inspect(School)
        code_mapper = inspect(SchoolAccessCode)
        app_mapper = inspect(SchoolRegistrationApplication)

        # 1. School <-> Redemption relationship
        self.assertIn("redemption", school_mapper.relationships)
        school_red_rel = school_mapper.relationships["redemption"]
        self.assertFalse(school_red_rel.uselist)
        self.assertEqual(school_red_rel.passive_deletes, "all")
        self.assertNotIn("delete-orphan", school_red_rel.cascade)

        # 2. Code <-> Redemptions relationship
        self.assertIn("redemptions", code_mapper.relationships)
        code_red_rel = code_mapper.relationships["redemptions"]
        self.assertEqual(code_red_rel.passive_deletes, "all")
        self.assertNotIn("delete-orphan", code_red_rel.cascade)

        # 3. Application <-> Redemption relationship
        self.assertIn("redemption", app_mapper.relationships)
        app_red_rel = app_mapper.relationships["redemption"]
        self.assertFalse(app_red_rel.uselist)
        self.assertTrue(app_red_rel.passive_deletes)
        self.assertNotIn("delete-orphan", app_red_rel.cascade)

    def test_01_code_hash_has_unique_constraint_without_duplicate_index(self):
        """Verifies code_hash unique constraint is present and column index is not redundantly duplicated."""
        table = SchoolAccessCode.__table__
        # Column index is False
        self.assertFalse(table.c.code_hash.index)

        # Unique constraint is present
        uq_names = [uq.name for uq in table.constraints if hasattr(uq, "columns") and "code_hash" in [col.name for col in uq.columns]]
        self.assertIn("uq_school_access_codes_code_hash", uq_names)

    def test_02_is_expired_handles_naive_and_aware_datetimes_safely(self):
        """Verifies is_expired safely handles None, naive datetimes, and aware datetimes with offsets."""
        code = SchoolAccessCode(
            code_hash="test_hash_1",
            code_prefix="DONEC-1234...5678",
            issuer_id=1,
            max_uses=1,
        )

        # 1. None
        code.expires_at = None
        self.assertFalse(code.is_expired)

        # 2. Naive future
        code.expires_at = datetime.now() + timedelta(days=2)
        self.assertFalse(code.is_expired)

        # 3. Naive past
        code.expires_at = datetime.now() - timedelta(days=2)
        self.assertTrue(code.is_expired)

        # 4. Aware UTC future
        code.expires_at = datetime.now(timezone.utc) + timedelta(days=2)
        self.assertFalse(code.is_expired)

        # 5. Aware UTC past
        code.expires_at = datetime.now(timezone.utc) - timedelta(days=2)
        self.assertTrue(code.is_expired)

        # 6. Aware with non-UTC offset (e.g., Africa/Lagos UTC+1)
        lagos_tz = timezone(timedelta(hours=1))
        code.expires_at = datetime.now(lagos_tz) + timedelta(hours=5)
        self.assertFalse(code.is_expired)

        code.expires_at = datetime.now(lagos_tz) - timedelta(hours=5)
        self.assertTrue(code.is_expired)

    def test_03_is_eligible_evaluates_active_not_revoked_not_expired_under_limit(self):
        """Verifies is_eligible reflects status, revocation, expiration, and usage limits."""
        code = SchoolAccessCode(
            code_hash="test_hash_2",
            code_prefix="DONEC-2345...6789",
            issuer_id=1,
            status=SchoolAccessCode.STATUS_ACTIVE,
            max_uses=2,
            times_redeemed=0,
            expires_at=datetime.now(timezone.utc) + timedelta(days=1),
        )
        self.assertTrue(code.is_eligible)

        # Revoked status
        code.status = SchoolAccessCode.STATUS_REVOKED
        self.assertFalse(code.is_eligible)
        code.status = SchoolAccessCode.STATUS_ACTIVE

        # Revoked timestamp set
        code.revoked_at = datetime.now(timezone.utc)
        self.assertFalse(code.is_eligible)
        code.revoked_at = None

        # Expired
        code.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        self.assertFalse(code.is_eligible)
        code.expires_at = datetime.now(timezone.utc) + timedelta(days=1)

        # Exhausted by times_redeemed
        code.times_redeemed = 2
        self.assertFalse(code.is_eligible)

        # Exhausted by status
        code.times_redeemed = 1
        code.status = SchoolAccessCode.STATUS_EXHAUSTED
        self.assertFalse(code.is_eligible)

    def test_04_database_check_constraints_retained(self):
        """Verifies database constraints for status, max_uses, times_redeemed, and usage ceiling."""
        table = SchoolAccessCode.__table__
        check_constraints = {
            c.name: str(c.sqltext)
            for c in table.constraints
            if hasattr(c, "sqltext")
        }
        self.assertIn("ck_school_access_codes_status_valid", check_constraints)
        self.assertIn("ck_school_access_codes_max_uses_positive", check_constraints)
        self.assertIn("ck_school_access_codes_times_redeemed_non_negative", check_constraints)
        self.assertIn("ck_school_access_codes_times_redeemed_lte_max_uses", check_constraints)

        self.assertIn("status IN ('ACTIVE', 'EXHAUSTED', 'REVOKED', 'EXPIRED')", check_constraints["ck_school_access_codes_status_valid"])
        self.assertIn("max_uses > 0", check_constraints["ck_school_access_codes_max_uses_positive"])
        self.assertIn("times_redeemed >= 0", check_constraints["ck_school_access_codes_times_redeemed_non_negative"])
        self.assertIn("times_redeemed <= max_uses", check_constraints["ck_school_access_codes_times_redeemed_lte_max_uses"])

    def test_05_redemption_uniqueness_and_optional_application(self):
        """Verifies that SchoolAccessCodeRedemption enforces school and application uniqueness while supporting multiple NULL applications."""
        table = SchoolAccessCodeRedemption.__table__
        # 1. school_id unique constraint present
        uq_constraints = [c for c in table.constraints if isinstance(c, UniqueConstraint)]
        uq_names = [c.name for c in uq_constraints]
        self.assertIn("uq_school_access_code_redemptions_school_id", uq_names)
        self.assertIn("uq_school_access_code_redemptions_application_id", uq_names)

        # 2. Standalone column indexes removed to avoid duplication
        self.assertFalse(table.c.school_id.index)
        self.assertFalse(table.c.application_id.index)

        # 3. Composite index ix_school_access_code_redemptions_code_redeemed_at is present
        index_names = [idx.name for idx in table.indexes]
        self.assertIn("ix_school_access_code_redemptions_code_redeemed_at", index_names)

        # 4. Verify multiple NULL applications are supported under the unique constraint
        issuer = User(full_name="Admin", email="adm_uq@donec.test", password_hash="pw")
        self.session.add(issuer)
        self.session.flush()

        code = SchoolAccessCode(
            code_hash="hash_uq_test",
            code_prefix="DONEC-UQ...0001",
            issuer_id=issuer.id,
            max_uses=5,
        )
        self.session.add(code)
        self.session.flush()

        sch1 = School(name="UQ School 1", email="uqs1@donec.test", phone="0801", address="Addr 1", owner_id=issuer.id)
        sch2 = School(name="UQ School 2", email="uqs2@donec.test", phone="0802", address="Addr 2", owner_id=issuer.id)
        self.session.add_all([sch1, sch2])
        self.session.flush()

        # Both have application_id=None -> must succeed
        r1 = SchoolAccessCodeRedemption(access_code_id=code.id, school_id=sch1.id, application_id=None, redeemed_by_applicant_email="a1@test.com")
        r2 = SchoolAccessCodeRedemption(access_code_id=code.id, school_id=sch2.id, application_id=None, redeemed_by_applicant_email="a2@test.com")
        self.session.add_all([r1, r2])
        self.session.flush()

        # 5. Verify duplicate application_id is rejected by unique constraint
        app = SchoolRegistrationApplication(
            school_name="UQ School 3", school_email="uqs3@donec.test", school_phone="0803",
            school_address="Addr 3", applicant_name="App 3", applicant_email="app3@test.com", applicant_phone="0803"
        )
        sch3 = School(name="UQ School 3", email="uqs3@donec.test", phone="0803", address="Addr 3", owner_id=issuer.id)
        sch4 = School(name="UQ School 4", email="uqs4@donec.test", phone="0804", address="Addr 4", owner_id=issuer.id)
        self.session.add_all([app, sch3, sch4])
        self.session.flush()

        r3 = SchoolAccessCodeRedemption(access_code_id=code.id, school_id=sch3.id, application_id=app.id, redeemed_by_applicant_email="app3@test.com")
        self.session.add(r3)
        self.session.flush()

        # Duplicate application_id on sch4 must raise IntegrityError
        r4 = SchoolAccessCodeRedemption(access_code_id=code.id, school_id=sch4.id, application_id=app.id, redeemed_by_applicant_email="app4@test.com")
        self.session.add(r4)
        with self.assertRaises(IntegrityError):
            self.session.flush()
        self.session.rollback()

    def test_06_relationships_and_backrefs(self):
        """Verifies ORM relationships between SchoolAccessCode, Redemptions, School, and Applications."""
        # Create Super Admin issuer
        issuer = User(
            full_name="Super Admin",
            email="admin@donec.test",
            password_hash="hashed_pw",
        )
        self.session.add(issuer)
        self.session.flush()

        # Create code
        code = SchoolAccessCode(
            code_hash="test_hash_rel",
            code_prefix="DONEC-REL...1234",
            issuer_id=issuer.id,
            status=SchoolAccessCode.STATUS_ACTIVE,
            max_uses=2,
        )
        self.session.add(code)
        self.session.flush()

        # Create School owned by issuer
        school = School(
            name="Test Grammar School",
            email="grammar@donec.test",
            phone="08012345678",
            address="123 Education Lane",
            owner_id=issuer.id,
            access_code_id=code.id,
        )
        self.session.add(school)
        self.session.flush()

        # Create application
        app = SchoolRegistrationApplication(
            school_name="Test Grammar School",
            school_email="grammar@donec.test",
            school_phone="08012345678",
            school_address="123 Education Lane",
            applicant_name="Principal User",
            applicant_email="principal@donec.test",
            applicant_phone="08087654321",
            status="APPROVED",
            access_code_id=code.id,
        )
        self.session.add(app)
        self.session.flush()

        # Create Redemption
        redemption = SchoolAccessCodeRedemption(
            access_code_id=code.id,
            school_id=school.id,
            application_id=app.id,
            redeemed_by_applicant_email="principal@donec.test",
        )
        self.session.add(redemption)
        self.session.flush()

        # Test backrefs
        self.assertEqual(len(code.redemptions), 1)
        self.assertEqual(code.redemptions[0].school_id, school.id)
        self.assertEqual(school.redemption.id, redemption.id)
        self.assertEqual(app.redemption.id, redemption.id)
        self.assertEqual(code.issuer.id, issuer.id)

    def test_07_revocation_does_not_delete_redemptions_or_alter_school_ownership(self):
        """Verifies ordinary code revocation preserves redemption records and School.owner_id."""
        issuer = User(full_name="Admin", email="issuer@donec.test", password_hash="hash")
        self.session.add(issuer)
        self.session.flush()

        code = SchoolAccessCode(
            code_hash="hash_rev",
            code_prefix="DONEC-REV...0001",
            issuer_id=issuer.id,
            status=SchoolAccessCode.STATUS_ACTIVE,
            max_uses=1,
            times_redeemed=1,
        )
        self.session.add(code)
        self.session.flush()

        school = School(
            name="School After Revocation",
            email="rev_test@donec.test",
            phone="08000000000",
            address="Street",
            owner_id=issuer.id,
            access_code_id=code.id,
        )
        self.session.add(school)
        self.session.flush()

        redemption = SchoolAccessCodeRedemption(
            access_code_id=code.id,
            school_id=school.id,
            redeemed_by_applicant_email="applicant@donec.test",
        )
        self.session.add(redemption)
        self.session.flush()

        # Revoke the code
        code.status = SchoolAccessCode.STATUS_REVOKED
        code.revoked_at = datetime.now(timezone.utc)
        code.revocation_reason = "Security test revocation."
        self.session.flush()

        # Verify redemption and school ownership survive untouched
        self.assertEqual(len(code.redemptions), 1)
        self.assertEqual(code.redemptions[0].id, redemption.id)
        self.assertEqual(school.owner_id, issuer.id)
        self.assertEqual(school.access_code_id, code.id)

    def test_08_orm_school_deletion_cascades_without_nulling_school_id(self):
        """Verifies that deleting a School with loaded redemption cascades and deletes redemption without attempting to set school_id to NULL."""
        issuer = User(full_name="Admin", email="del_adm@donec.test", password_hash="hash")
        self.session.add(issuer)
        self.session.flush()

        code = SchoolAccessCode(
            code_hash="hash_del_test",
            code_prefix="DONEC-DEL...0001",
            issuer_id=issuer.id,
        )
        self.session.add(code)
        self.session.flush()

        school = School(
            name="Deletion Test School",
            email="del_school@donec.test",
            phone="08011112222",
            address="Cascade Ave",
            owner_id=issuer.id,
            access_code_id=code.id,
        )
        self.session.add(school)
        self.session.flush()

        redemption = SchoolAccessCodeRedemption(
            access_code_id=code.id,
            school_id=school.id,
            redeemed_by_applicant_email="applicant@donec.test",
        )
        self.session.add(redemption)
        self.session.flush()

        redemption_id = redemption.id

        # Access relationship so it is loaded in the ORM session
        self.assertEqual(school.redemption.id, redemption_id)

        # Deleting school must follow database cascade and NOT fail with NOT NULL constraint violation on school_id
        self.session.delete(school)
        self.session.commit()

        # Verify redemption was deleted from database by foreign key cascade
        s2 = self.Session()
        try:
            remaining_redemption = s2.get(SchoolAccessCodeRedemption, redemption_id)
            self.assertIsNone(remaining_redemption)
        finally:
            s2.close()

    def test_09_orm_school_deletion_with_unloaded_redemption_passive_deletes(self):
        """Verifies that deleting a School with unloaded redemption uses passive_deletes without attempting to null or load."""
        issuer = User(full_name="Admin", email="pass_adm@donec.test", password_hash="hash")
        self.session.add(issuer)
        self.session.flush()

        code = SchoolAccessCode(
            code_hash="hash_pass_test",
            code_prefix="DONEC-PAS...0001",
            issuer_id=issuer.id,
        )
        self.session.add(code)
        self.session.flush()

        school = School(
            name="Passive Delete School",
            email="passive_school@donec.test",
            phone="08022223333",
            address="Passive Way",
            owner_id=issuer.id,
            access_code_id=code.id,
        )
        self.session.add(school)
        self.session.flush()

        redemption = SchoolAccessCodeRedemption(
            access_code_id=code.id,
            school_id=school.id,
            redeemed_by_applicant_email="applicant@donec.test",
        )
        self.session.add(redemption)
        self.session.flush()
        self.session.commit()

        # In a new session, load school without loading redemption
        s2 = self.Session()
        try:
            school_to_delete = s2.get(School, school.id)
            # Delete without accessing school_to_delete.redemption
            s2.delete(school_to_delete)
            # Must succeed without error
            s2.flush()
        finally:
            s2.rollback()
            s2.close()

    def test_10_removing_redemption_from_orm_relationship_does_not_silently_delete_it(self):
        """Verifies that disassociating or removing a redemption from an ORM relationship does not silently delete the record."""
        issuer = User(full_name="Admin", email="dis_adm@donec.test", password_hash="hash")
        self.session.add(issuer)
        self.session.flush()

        code = SchoolAccessCode(
            code_hash="hash_dis_test",
            code_prefix="DONEC-DIS...0001",
            issuer_id=issuer.id,
            max_uses=2,
        )
        self.session.add(code)
        self.session.flush()

        school = School(
            name="Disassociate School",
            email="dis_school@donec.test",
            phone="08033334444",
            address="Disassociation Blvd",
            owner_id=issuer.id,
            access_code_id=code.id,
        )
        self.session.add(school)
        self.session.flush()

        redemption = SchoolAccessCodeRedemption(
            access_code_id=code.id,
            school_id=school.id,
            redeemed_by_applicant_email="applicant@donec.test",
        )
        self.session.add(redemption)
        self.session.flush()
        redemption_id = redemption.id

        # 1. Removing from code.redemptions collection must not delete redemption from session
        self.assertIn(redemption, code.redemptions)
        code.redemptions.remove(redemption)
        self.assertNotIn(redemption, self.session.deleted)
        # Re-attach
        code.redemptions.append(redemption)

        # 2. Setting school.redemption = None must not mark redemption as deleted orphan
        self.assertEqual(school.redemption.id, redemption_id)
        school.redemption = None
        self.assertNotIn(redemption, self.session.deleted)

    def test_11_deleting_application_sets_application_id_null_and_retains_redemption(self):
        """Verifies that deleting an application follows ON DELETE SET NULL, preserving the redemption and clearing application_id."""
        issuer = User(full_name="Admin", email="app_del_adm@donec.test", password_hash="hash")
        self.session.add(issuer)
        self.session.flush()

        code = SchoolAccessCode(
            code_hash="hash_app_del_test",
            code_prefix="DONEC-APD...0001",
            issuer_id=issuer.id,
        )
        self.session.add(code)
        self.session.flush()

        school = School(
            name="App Delete School",
            email="app_del_school@donec.test",
            phone="08044445555",
            address="Application Ave",
            owner_id=issuer.id,
            access_code_id=code.id,
        )
        self.session.add(school)
        self.session.flush()

        app = SchoolRegistrationApplication(
            school_name="App Delete School",
            school_email="app_del_school@donec.test",
            school_phone="08044445555",
            school_address="Application Ave",
            applicant_name="Applicant",
            applicant_email="applicant@donec.test",
            applicant_phone="08044445555",
            status="APPROVED",
            access_code_id=code.id,
        )
        self.session.add(app)
        self.session.flush()

        redemption = SchoolAccessCodeRedemption(
            access_code_id=code.id,
            school_id=school.id,
            application_id=app.id,
            redeemed_by_applicant_email="applicant@donec.test",
        )
        self.session.add(redemption)
        self.session.flush()
        redemption_id = redemption.id
        app_id = app.id

        # Case A: Deleting application when redemption is loaded in session
        self.assertEqual(app.redemption.id, redemption_id)
        self.session.delete(app)
        self.session.flush()

        # Redemption survives, application_id set to None
        loaded_redemption = self.session.get(SchoolAccessCodeRedemption, redemption_id)
        self.assertIsNotNone(loaded_redemption)
        self.assertIsNone(loaded_redemption.application_id)
        self.session.commit()

        # Case B: In a new session with an unloaded redemption, DB foreign key ON DELETE SET NULL works
        s2 = self.Session()
        try:
            app2 = SchoolRegistrationApplication(
                school_name="App Delete School 2",
                school_email="app_del2@donec.test",
                school_phone="08055556666",
                school_address="Application St",
                applicant_name="Applicant 2",
                applicant_email="applicant2@donec.test",
                applicant_phone="08055556666",
                status="APPROVED",
                access_code_id=code.id,
            )
            s2.add(app2)
            s2.flush()

            sch2 = School(
                name="App Delete School 2",
                email="app_del2@donec.test",
                phone="08055556666",
                address="Application St",
                owner_id=issuer.id,
                access_code_id=code.id,
            )
            s2.add(sch2)
            s2.flush()

            r2 = SchoolAccessCodeRedemption(
                access_code_id=code.id,
                school_id=sch2.id,
                application_id=app2.id,
                redeemed_by_applicant_email="applicant2@donec.test",
            )
            s2.add(r2)
            s2.flush()
            s2.commit()

            # Now delete app2 in another session without loading r2
            s3 = self.Session()
            try:
                app2_to_delete = s3.get(SchoolRegistrationApplication, app2.id)
                s3.delete(app2_to_delete)
                s3.commit()

                # Verify r2 survived with application_id set to NULL
                r2_survived = s3.get(SchoolAccessCodeRedemption, r2.id)
                self.assertIsNotNone(r2_survived)
                self.assertIsNone(r2_survived.application_id)
            finally:
                s3.rollback()
                s3.close()
        finally:
            s2.rollback()
            s2.close()


if __name__ == "__main__":
    unittest.main()
