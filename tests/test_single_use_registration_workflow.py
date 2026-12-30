import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from sqlalchemy import event, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.pool import StaticPool
from werkzeug.security import generate_password_hash

from app import create_app
from app.config import Config
from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.permission import Permission
from app.models.role import Role
from app.models.role_permission import RolePermission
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
from app.models.verification_code import VerificationCode, VerificationPurpose
from app.services.auth.auth_service import AuthService
from app.services.auth.school_access_code_service import (
    ConflictError,
    SchoolAccessCodeService,
)
from app.services.auth.school_registration_service import SchoolRegistrationService
from app.services.auth.verification_service import VerificationService


class _SQLiteWorkflowConfig(Config):
    ACADEMIXHIVE_ENV = "testing"
    TESTING = True
    DEBUG = False
    SECRET_KEY = "test-workflow-secret-key"
    JWT_SECRET_KEY = "test-workflow-jwt-secret-key"
    SQLALCHEMY_DATABASE_URI = "sqlite://"
    SQLALCHEMY_ENGINE_OPTIONS = {
        "connect_args": {"check_same_thread": False},
        "poolclass": StaticPool,
    }


class TestSingleUseRegistrationWorkflow(unittest.TestCase):
    """
    End-to-end automated unit + API route verification of the mandatory
    single-use access-code registration & issuer-only approval architecture
    running safely in isolated in-memory SQLite with foreign keys enabled.
    """

    @classmethod
    def setUpClass(cls):
        cls.app = create_app(_SQLiteWorkflowConfig)
        cls.app_context = cls.app.app_context()
        cls.app_context.push()
        cls.client = cls.app.test_client()

        @event.listens_for(db.engine, "connect")
        def set_sqlite_pragma(dbapi_connection, connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

        tables = [
            Role.__table__,
            Permission.__table__,
            RolePermission.__table__,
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
                t.create(db.engine)
        finally:
            for table, idxs in saved_indexes.items():
                table.indexes.update(idxs)

        cls.role_sa = Role(name="SUPER_ADMIN")
        cls.role_principal = Role(name="PRINCIPAL")
        cls.role_teacher = Role(name="TEACHER")
        db.session.add_all([cls.role_sa, cls.role_principal, cls.role_teacher])
        db.session.flush()

        p_manage = Permission(name="manage_school", description="Manage school")
        db.session.add(p_manage)
        db.session.flush()
        db.session.add_all([
            RolePermission(role_id=cls.role_sa.id, permission_id=p_manage.id),
            RolePermission(role_id=cls.role_principal.id, permission_id=p_manage.id),
        ])

        pw_hash = generate_password_hash("StrongPassword123!")
        cls.sa_alpha = User(
            full_name="Alpha SA", email="alpha_wf@test.com", phone="08010000001",
            school_id=None, password_hash=pw_hash, is_active=True,
        )
        cls.sa_beta = User(
            full_name="Beta SA", email="beta_wf@test.com", phone="08010000002",
            school_id=None, password_hash=pw_hash, is_active=True,
        )
        cls.sa_inactive = User(
            full_name="Inactive SA", email="inactive_wf@test.com", phone="08010000003",
            school_id=None, password_hash=pw_hash, is_active=False,
        )
        db.session.add_all([cls.sa_alpha, cls.sa_beta, cls.sa_inactive])
        db.session.flush()
        db.session.add_all([
            UserRole(user_id=cls.sa_alpha.id, role_id=cls.role_sa.id, school_id=None),
            UserRole(user_id=cls.sa_beta.id, role_id=cls.role_sa.id, school_id=None),
            UserRole(user_id=cls.sa_inactive.id, role_id=cls.role_sa.id, school_id=None),
        ])
        db.session.commit()

        cls.token_alpha = AuthService.create_access_token(cls.sa_alpha)
        cls.token_beta = AuthService.create_access_token(cls.sa_beta)

    @classmethod
    def tearDownClass(cls):
        try:
            db.session.remove()
            db.engine.dispose()
        finally:
            cls.app_context.pop()

    def tearDown(self):
        db.session.rollback()

    def _auth(self, token):
        return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    def _otp(self, email):
        otp, _ = VerificationService.generate_code(
            email=email,
            purpose=VerificationPurpose.SCHOOL_REGISTRATION,
            school_id=None,
            exact_scope=True,
        )
        return otp

    def test_01_multi_use_fields_rejected_on_generation_and_status_filter(self):
        # max_uses disallowed on POST /api/admin/school-access-codes
        res = self.client.post(
            "/api/admin/school-access-codes",
            headers=self._auth(self.token_alpha),
            json={"max_uses": 3},
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Fields not allowed: max_uses", res.get_json()["error"])

        # EXHAUSTED disallowed in status filter
        res_ex = self.client.get(
            "/api/admin/school-access-codes?status=EXHAUSTED",
            headers=self._auth(self.token_alpha),
        )
        self.assertEqual(res_ex.status_code, 400)

        # Valid generation returns single-use response without max_uses / times_redeemed
        gen = self.client.post(
            "/api/admin/school-access-codes",
            headers=self._auth(self.token_alpha),
            json={"expires_in_days": 7},
        )
        self.assertEqual(gen.status_code, 201)
        data = gen.get_json()
        self.assertNotIn("max_uses", data)
        self.assertNotIn("times_redeemed", data)
        self.assertEqual(data["status"], "ACTIVE")

    def test_02_public_validate_access_code_lifecycle(self):
        gen = SchoolAccessCodeService.generate_access_code(self.sa_alpha, expires_in_days=7)
        raw = gen["code"]

        # Success without reserving
        res = self.client.post("/api/school-registrations/validate-access-code", json={"access_code": raw})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["valid"])
        self.assertNotIn("code", data)
        self.assertNotIn("code_prefix", data)
        self.assertNotIn("issuer_id", data)
        self.assertNotIn("code_hash", data)
        self.assertEqual(db.session.get(SchoolAccessCode, gen["id"]).status, "ACTIVE")

        # Case-insensitive + surrounding whitespace canonicalization validates without reserving
        res_canon = self.client.post(
            "/api/school-registrations/validate-access-code",
            json={"access_code": f"  {raw.lower()}  "},
        )
        self.assertEqual(res_canon.status_code, 200)
        self.assertEqual(db.session.get(SchoolAccessCode, gen["id"]).status, "ACTIVE")

        # Missing / null / empty / whitespace
        for bad in (None, "", "   "):
            r = self.client.post(
                "/api/school-registrations/validate-access-code",
                json={"access_code": bad},
            )
            self.assertEqual(r.status_code, 400)

        r_missing = self.client.post("/api/school-registrations/validate-access-code", json={})
        self.assertEqual(r_missing.status_code, 400)

        # Non-existent, expired, and revoked codes must produce uniform non-enumerating errors
        r_unknown = self.client.post(
            "/api/school-registrations/validate-access-code",
            json={"access_code": "INVALID-CODE"},
        )
        self.assertEqual(r_unknown.status_code, 400)
        expected_err = r_unknown.get_json()["error"]
        self.assertEqual(expected_err, "Invalid or ineligible access code.")

        exp_gen = SchoolAccessCodeService.generate_access_code(self.sa_alpha, expires_in_days=1)
        db.session.get(SchoolAccessCode, exp_gen["id"]).expires_at = datetime.now(timezone.utc) - timedelta(hours=1)
        db.session.commit()
        r_exp = self.client.post(
            "/api/school-registrations/validate-access-code",
            json={"access_code": exp_gen["code"]},
        )
        self.assertEqual(r_exp.status_code, 400)
        self.assertEqual(r_exp.get_json()["error"], expected_err)

        rev_gen = SchoolAccessCodeService.generate_access_code(self.sa_alpha)
        SchoolAccessCodeService.revoke_access_code(self.sa_alpha, rev_gen["id"])
        r_rev = self.client.post(
            "/api/school-registrations/validate-access-code",
            json={"access_code": rev_gen["code"]},
        )
        self.assertEqual(r_rev.status_code, 400)
        self.assertEqual(r_rev.get_json()["error"], expected_err)

    @patch("app.services.auth.verification_service.send_email", return_value=True)
    def test_03_send_verification_and_verify_email_binding(self, mock_send):
        code_a = SchoolAccessCodeService.generate_access_code(self.sa_alpha)
        code_b = SchoolAccessCodeService.generate_access_code(self.sa_alpha)

        # send-verification-code requires valid access_code
        res_no_code = self.client.post(
            "/api/school-registrations/send-verification-code",
            json={"applicant_email": "p_bind@test.com"},
        )
        self.assertEqual(res_no_code.status_code, 400)

        # Verify OTP upfront -> returns bound verification_token
        res_send = self.client.post(
            "/api/school-registrations/send-verification-code",
            json={"applicant_email": "p_bind@test.com", "access_code": code_a["code"]},
        )
        self.assertEqual(res_send.status_code, 200)

        otp = self._otp("p_bind@test.com")
        res_ver = self.client.post(
            "/api/school-registrations/verify-email",
            json={
                "applicant_email": "p_bind@test.com",
                "access_code": code_a["code"],
                "verification_code": otp,
            },
        )
        self.assertEqual(res_ver.status_code, 200)
        token = res_ver.get_json()["verification_token"]

        # Changing applicant_email after verification is rejected
        r_diff_email = self.client.post(
            "/api/school-registrations/apply",
            json={
                "school_name": "Changed Email School",
                "school_email": "changed_em@test.com",
                "school_phone": "08011112222",
                "school_address": "1 Road",
                "applicant_name": "Principal",
                "applicant_email": "attacker@test.com",
                "applicant_phone": "08033334444",
                "access_code": code_a["code"],
                "verification_token": token,
            },
        )
        self.assertEqual(r_diff_email.status_code, 400)
        self.assertIn("does not match", r_diff_email.get_json()["error"])

        # Changing access_code after verification is rejected
        r_diff_code = self.client.post(
            "/api/school-registrations/apply",
            json={
                "school_name": "Changed Code School",
                "school_email": "changed_cd@test.com",
                "school_phone": "08011112222",
                "school_address": "1 Road",
                "applicant_name": "Principal",
                "applicant_email": "p_bind@test.com",
                "applicant_phone": "08033334444",
                "access_code": code_b["code"],
                "verification_token": token,
            },
        )
        self.assertEqual(r_diff_code.status_code, 400)

        # Missing token, raw verification_code, and BOTH verification_code+verification_token fail
        r_missing_tok = self.client.post(
            "/api/school-registrations/apply",
            json={
                "school_name": "No Token School",
                "school_email": "no_tok@test.com",
                "school_phone": "08011112222",
                "school_address": "1 Road",
                "applicant_name": "Principal",
                "applicant_email": "p_bind@test.com",
                "applicant_phone": "08033334444",
                "access_code": code_a["code"],
            },
        )
        self.assertEqual(r_missing_tok.status_code, 400)

        r_raw_vc_only = self.client.post(
            "/api/school-registrations/apply",
            json={
                "school_name": "Raw OTP School",
                "school_email": "raw_otp@test.com",
                "school_phone": "08011112222",
                "school_address": "1 Road",
                "applicant_name": "Principal",
                "applicant_email": "p_bind@test.com",
                "applicant_phone": "08033334444",
                "access_code": code_a["code"],
                "verification_code": otp,
            },
        )
        self.assertEqual(r_raw_vc_only.status_code, 400)

        r_both = self.client.post(
            "/api/school-registrations/apply",
            json={
                "school_name": "Both Proof School",
                "school_email": "both_proof@test.com",
                "school_phone": "08011112222",
                "school_address": "1 Road",
                "applicant_name": "Principal",
                "applicant_email": "p_bind@test.com",
                "applicant_phone": "08033334444",
                "access_code": code_a["code"],
                "verification_code": otp,
                "verification_token": token,
            },
        )
        self.assertEqual(r_both.status_code, 400)

        # Expired signed verification_token is rejected
        with patch.object(SchoolRegistrationService, "VERIFICATION_TOKEN_MAX_AGE_SECONDS", -1):
            r_exp_tok = self.client.post(
                "/api/school-registrations/apply",
                json={
                    "school_name": "Expired Token School",
                    "school_email": "exp_tok@test.com",
                    "school_phone": "08011112222",
                    "school_address": "1 Road",
                    "applicant_name": "Principal",
                    "applicant_email": "p_bind@test.com",
                    "applicant_phone": "08033334444",
                    "access_code": code_a["code"],
                    "verification_token": token,
                },
            )
            self.assertEqual(r_exp_tok.status_code, 400)
            self.assertIn("expired", r_exp_tok.get_json()["error"].lower())

        # Valid submission with exact bound email + access_code succeeds and stays PENDING without school/principal
        r_bound_ok = self.client.post(
            "/api/school-registrations/apply",
            json={
                "school_name": "Bound Token School",
                "school_email": "bound_token@test.com",
                "school_phone": "08011112222",
                "school_address": "1 Road",
                "applicant_name": "Principal",
                "applicant_email": "p_bind@test.com",
                "applicant_phone": "08033334444",
                "access_code": code_a["code"],
                "verification_token": token,
            },
        )
        self.assertEqual(r_bound_ok.status_code, 201)
        bound_app = db.session.get(SchoolRegistrationApplication, r_bound_ok.get_json()["id"])
        self.assertIsNone(bound_app.created_school_id)
        self.assertIsNone(bound_app.created_principal_id)
        self.assertIsNone(bound_app.reviewed_by_user_id)
        self.assertIsNone(bound_app.reviewed_at)

        # Reject bound_app so code_a becomes ACTIVE again, then confirm reusing the same
        # verification record/token for another application still fails with 409 Conflict.
        SchoolRegistrationService.reject_application(
            self.sa_alpha, bound_app.id, "Release code for replay test"
        )
        r_reuse_tok = self.client.post(
            "/api/school-registrations/apply",
            json={
                "school_name": "Reuse Token School",
                "school_email": "reuse_tok@test.com",
                "school_phone": "08011112223",
                "school_address": "2 Road",
                "applicant_name": "Principal 2",
                "applicant_email": "p_bind@test.com",
                "applicant_phone": "08033334445",
                "access_code": code_a["code"],
                "verification_token": token,
            },
        )
        self.assertEqual(r_reuse_tok.status_code, 409)

        # Expired verification OTP is rejected at verify-email and never issues a token
        code_c = SchoolAccessCodeService.generate_access_code(self.sa_alpha)
        expired_otp = self._otp("expired_otp@test.com")
        vc_exp = VerificationCode.query.filter_by(email="expired_otp@test.com").order_by(VerificationCode.id.desc()).first()
        vc_exp.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.session.commit()
        r_exp_otp = self.client.post(
            "/api/school-registrations/verify-email",
            json={
                "applicant_email": "expired_otp@test.com",
                "access_code": code_c["code"],
                "verification_code": expired_otp,
            },
        )
        self.assertEqual(r_exp_otp.status_code, 400)

        # Trusting client boolean email_verified / principal_email_verified is rejected
        for forged_field in ("email_verified", "principal_email_verified"):
            r_forged = self.client.post(
                "/api/school-registrations/apply",
                json={
                    "school_name": "Forged Verified",
                    "school_email": "forged_ver@test.com",
                    "school_phone": "08011112222",
                    "school_address": "1 Road",
                    "applicant_name": "Principal",
                    "applicant_email": "p_bind@test.com",
                    "applicant_phone": "08033334444",
                    "access_code": code_a["code"],
                    "verification_token": token,
                    forged_field: True,
                },
            )
            self.assertEqual(r_forged.status_code, 400)

    def _token(self, email: str, raw_code: str) -> str:
        otp = self._otp(email)
        return SchoolRegistrationService.verify_applicant_email(
            applicant_email=email,
            access_code=raw_code,
            verification_code=otp,
        )["verification_token"]

    def _mint_token_direct(self, email: str, code_id: int) -> str:
        otp = self._otp(email)
        vc_rec = VerificationService.verify_code_and_get_record(
            email=email.strip().lower(),
            code=otp,
            purpose=VerificationPurpose.SCHOOL_REGISTRATION,
            school_id=None,
            exact_scope=True,
            commit=True,
        )
        return SchoolRegistrationService._create_verification_token(
            vc_id=vc_rec.id,
            applicant_email=email.strip().lower(),
            access_code_id=code_id,
        )

    def test_04_apply_and_register_reserve_without_provisioning_and_block_duplicates(self):
        code1 = SchoolAccessCodeService.generate_access_code(self.sa_alpha)
        code2 = SchoolAccessCodeService.generate_access_code(self.sa_beta)

        # Missing / null / empty / whitespace codes rejected on BOTH /apply and /register
        for endpoint in ("/api/school-registrations/apply", "/api/school-registrations/register"):
            for bad_code in (None, "", "   "):
                payload = {
                    "school_name": "No Code",
                    "school_email": "nocode@test.com",
                    "school_phone": "0801",
                    "school_address": "Addr",
                    "applicant_name": "App",
                    "applicant_email": "nocode_p@test.com",
                    "applicant_phone": "0802",
                    "verification_token": "tok",
                    "access_code": bad_code,
                }
                res = self.client.post(endpoint, json=payload)
                self.assertEqual(res.status_code, 400)

        # Submit valid application on /register -> MUST stay PENDING, NEVER provision School!
        tok1 = self._token("reg_p1@test.com", code1["code"])
        school_count_before = School.query.count()
        user_count_before = User.query.count()

        res_sub = self.client.post(
            "/api/school-registrations/register",
            json={
                "school_name": "Pending Register Academy",
                "school_email": "pending_reg1@test.com",
                "school_phone": "08011110001",
                "school_address": "10 Pending Rd",
                "applicant_name": "Pending Principal",
                "applicant_email": "reg_p1@test.com",
                "applicant_phone": "08011110002",
                "verification_token": tok1,
                "access_code": code1["code"],
            },
        )
        self.assertEqual(res_sub.status_code, 201)
        app_data = res_sub.get_json()
        self.assertEqual(app_data["status"], "PENDING")
        self.assertEqual(app_data["access_code_id"], code1["id"])
        self.assertTrue(app_data["principal_email_verified"])
        self.assertEqual(School.query.count(), school_count_before)
        self.assertEqual(User.query.count(), user_count_before)

        # Code is now RESERVED: public validation and duplicate submission return identical
        # uniform 400 Invalid or ineligible access code without exposing RESERVED state.
        res_val_reserved = self.client.post(
            "/api/school-registrations/validate-access-code",
            json={"access_code": code1["code"]},
        )
        self.assertEqual(res_val_reserved.status_code, 400)
        self.assertEqual(res_val_reserved.get_json()["error"], "Invalid or ineligible access code.")

        tok_dup = self._mint_token_direct("reg_dup@test.com", code1["id"])
        res_dup = self.client.post(
            "/api/school-registrations/apply",
            json={
                "school_name": "Duplicate Attempt",
                "school_email": "dup_attempt@test.com",
                "school_phone": "08022220001",
                "school_address": "20 Dup Rd",
                "applicant_name": "Dup Principal",
                "applicant_email": "reg_dup@test.com",
                "applicant_phone": "08022220002",
                "verification_token": tok_dup,
                "access_code": code1["code"],
            },
        )
        self.assertEqual(res_dup.status_code, 400)
        self.assertEqual(res_dup.get_json()["error"], "Invalid or ineligible access code.")

        # Issuer isolation: Beta cannot view, approve, or reject Alpha's application
        res_list_beta = self.client.get(
            "/api/admin/school-registrations",
            headers=self._auth(self.token_beta),
        )
        self.assertEqual(res_list_beta.status_code, 200)
        self.assertNotIn(app_data["id"], [i["id"] for i in res_list_beta.get_json()["items"]])

        res_det_beta = self.client.get(
            f"/api/admin/school-registrations/{app_data['id']}",
            headers=self._auth(self.token_beta),
        )
        self.assertEqual(res_det_beta.status_code, 403)

        res_app_beta = self.client.post(
            f"/api/admin/school-registrations/{app_data['id']}/approve",
            headers=self._auth(self.token_beta),
        )
        self.assertEqual(res_app_beta.status_code, 403)

        res_rej_beta = self.client.post(
            f"/api/admin/school-registrations/{app_data['id']}/reject",
            headers=self._auth(self.token_beta),
            json={"rejection_reason": "Unauthorized"},
        )
        self.assertEqual(res_rej_beta.status_code, 403)

        # Alpha approves -> provisions School, Principal, UserRole, Redemption atomically
        with patch("app.services.auth.school_registration_service.send_email", return_value=True):
            res_approve = self.client.post(
                f"/api/admin/school-registrations/{app_data['id']}/approve",
                headers=self._auth(self.token_alpha),
            )
        self.assertEqual(res_approve.status_code, 200)
        approved = res_approve.get_json()
        self.assertEqual(approved["application"]["status"], "APPROVED")
        self.assertEqual(approved["school"]["owner_id"], self.sa_alpha.id)
        self.assertEqual(approved["school"]["access_code_id"], code1["id"])

        code_rec = db.session.get(SchoolAccessCode, code1["id"])
        self.assertEqual(code_rec.status, "REDEEMED")
        self.assertIsNotNone(code_rec.redeemed_at)

        redemption = SchoolAccessCodeRedemption.query.filter_by(access_code_id=code1["id"]).first()
        self.assertIsNotNone(redemption)
        self.assertEqual(redemption.school_id, approved["school"]["id"])
        self.assertEqual(redemption.application_id, app_data["id"])

        # Duplicate approval fails with 409 Conflict and creates no extra school
        res_dup_approve = self.client.post(
            f"/api/admin/school-registrations/{app_data['id']}/approve",
            headers=self._auth(self.token_alpha),
        )
        self.assertEqual(res_dup_approve.status_code, 409)

        # Cannot reject after approval -> 409
        res_post_rej = self.client.post(
            f"/api/admin/school-registrations/{app_data['id']}/reject",
            headers=self._auth(self.token_alpha),
            json={"rejection_reason": "Too late"},
        )
        self.assertEqual(res_post_rej.status_code, 409)

        # Redeemed code cannot authorize a new application (400 uniform invalid/ineligible)
        tok_after = self._mint_token_direct("after_redeem@test.com", code1["id"])
        res_after = self.client.post(
            "/api/school-registrations/apply",
            json={
                "school_name": "Reuse Redeemed",
                "school_email": "reuse_redeemed@test.com",
                "school_phone": "08033330001",
                "school_address": "Addr",
                "applicant_name": "Principal",
                "applicant_email": "after_redeem@test.com",
                "applicant_phone": "08033330002",
                "verification_token": tok_after,
                "access_code": code1["code"],
            },
        )
        self.assertEqual(res_after.status_code, 400)
        self.assertEqual(res_after.get_json()["error"], "Invalid or ineligible access code.")

        # Beta approves their own code2 cleanly too
        tok2 = self._token("beta_app@test.com", code2["code"])
        app2 = SchoolRegistrationService.submit_application({
            "school_name": "Beta Pending School",
            "school_email": "beta_pending@test.com",
            "school_phone": "08044440001",
            "school_address": "Beta St",
            "applicant_name": "Beta Principal",
            "applicant_email": "beta_app@test.com",
            "applicant_phone": "08044440002",
            "verification_token": tok2,
            "access_code": code2["code"],
        })
        self.assertEqual(app2.access_code_id, code2["id"])

    def test_05_rejection_releases_reservation_and_respects_revoked_and_expired(self):
        # A. Valid code rejected -> returns to ACTIVE and accepts replacement application
        code_ok = SchoolAccessCodeService.generate_access_code(self.sa_alpha)
        app1 = SchoolRegistrationService.submit_application({
            "school_name": "First Try School",
            "school_email": "first_try@test.com",
            "school_phone": "08055550001",
            "school_address": "Addr 1",
            "applicant_name": "First Principal",
            "applicant_email": "first_try_p@test.com",
            "applicant_phone": "08055550002",
            "verification_token": self._token("first_try_p@test.com", code_ok["code"]),
            "access_code": code_ok["code"],
        })
        # Blank/whitespace rejection reasons are rejected with 400
        for bad_reason in ("", "   "):
            r_bad_rej = self.client.post(
                f"/api/admin/school-registrations/{app1.id}/reject",
                headers=self._auth(self.token_alpha),
                json={"rejection_reason": bad_reason},
            )
            self.assertEqual(r_bad_rej.status_code, 400)

        SchoolRegistrationService.reject_application(self.sa_alpha, app1.id, "  Docs incomplete  ")
        app1_db = db.session.get(SchoolRegistrationApplication, app1.id)
        self.assertEqual(app1_db.rejection_reason, "Docs incomplete")
        self.assertEqual(app1_db.reviewed_by_user_id, self.sa_alpha.id)
        self.assertIsNotNone(app1_db.reviewed_at)
        self.assertIsNone(app1_db.created_school_id)
        self.assertIsNone(app1_db.created_principal_id)

        self.assertEqual(db.session.get(SchoolAccessCode, code_ok["id"]).status, "ACTIVE")
        res1_db = SchoolAccessCodeReservation.query.filter_by(application_id=app1.id).first()
        self.assertEqual(res1_db.status, "RELEASED")
        self.assertIsNotNone(res1_db.released_at)
        # Rejected application cannot later be approved
        with self.assertRaises(ConflictError):
            SchoolRegistrationService.approve_application(self.sa_alpha, app1.id)

        # Replacement application succeeds using released code
        app2 = SchoolRegistrationService.submit_application({
            "school_name": "Replacement School",
            "school_email": "replacement@test.com",
            "school_phone": "08055550003",
            "school_address": "Addr 2",
            "applicant_name": "Replacement Principal",
            "applicant_email": "replace_p@test.com",
            "applicant_phone": "08055550004",
            "verification_token": self._token("replace_p@test.com", code_ok["code"]),
            "access_code": code_ok["code"],
        })
        with patch("app.services.auth.school_registration_service.send_email", return_value=True):
            res = SchoolRegistrationService.approve_application(self.sa_alpha, app2.id)
        self.assertEqual(res["school"].access_code_id, code_ok["id"])
        res2_db = SchoolAccessCodeReservation.query.filter_by(application_id=app2.id).first()
        self.assertEqual(res2_db.status, "CONVERTED")
        self.assertIsNotNone(res2_db.converted_at)

        # B. Revoked while RESERVED -> blocks approval & stays REVOKED on rejection
        code_rev = SchoolAccessCodeService.generate_access_code(self.sa_alpha)
        app_rev = SchoolRegistrationService.submit_application({
            "school_name": "Revoked While Pending",
            "school_email": "rev_pending@test.com",
            "school_phone": "08055550005",
            "school_address": "Addr 3",
            "applicant_name": "Rev Principal",
            "applicant_email": "rev_pending_p@test.com",
            "applicant_phone": "08055550006",
            "verification_token": self._token("rev_pending_p@test.com", code_rev["code"]),
            "access_code": code_rev["code"],
        })
        SchoolAccessCodeService.revoke_access_code(self.sa_alpha, code_rev["id"], "Security revoke")
        with self.assertRaises(ValueError):
            SchoolRegistrationService.approve_application(self.sa_alpha, app_rev.id)
        SchoolRegistrationService.reject_application(self.sa_alpha, app_rev.id, "Code revoked")
        self.assertEqual(db.session.get(SchoolAccessCode, code_rev["id"]).status, "REVOKED")

        # C. Expired while RESERVED -> blocks approval & transitions to EXPIRED on rejection
        code_exp = SchoolAccessCodeService.generate_access_code(self.sa_alpha, expires_in_days=1)
        app_exp = SchoolRegistrationService.submit_application({
            "school_name": "Expired While Pending",
            "school_email": "exp_pending@test.com",
            "school_phone": "08055550007",
            "school_address": "Addr 4",
            "applicant_name": "Exp Principal",
            "applicant_email": "exp_pending_p@test.com",
            "applicant_phone": "08055550008",
            "verification_token": self._token("exp_pending_p@test.com", code_exp["code"]),
            "access_code": code_exp["code"],
        })
        db.session.get(SchoolAccessCode, code_exp["id"]).expires_at = datetime.now(timezone.utc) - timedelta(hours=1)
        db.session.commit()
        with self.assertRaises(ValueError):
            SchoolRegistrationService.approve_application(self.sa_alpha, app_exp.id)
        SchoolRegistrationService.reject_application(self.sa_alpha, app_exp.id, "Code expired")
        self.assertEqual(db.session.get(SchoolAccessCode, code_exp["id"]).status, "EXPIRED")

    def test_06_rollback_on_approval_failure_leaves_zero_partial_records(self):
        code = SchoolAccessCodeService.generate_access_code(self.sa_alpha)
        app = SchoolRegistrationService.submit_application({
            "school_name": "Rollback Approval School",
            "school_email": "rb_approve@test.com",
            "school_phone": "08066660001",
            "school_address": "RB Ave",
            "applicant_name": "RB Principal",
            "applicant_email": "rb_approve_p@test.com",
            "applicant_phone": "08066660002",
            "verification_token": self._token("rb_approve_p@test.com", code["code"]),
            "access_code": code["code"],
        })

        with patch.object(db.session, "commit", side_effect=RuntimeError("Forced failure")):
            with self.assertRaises(RuntimeError):
                SchoolRegistrationService.approve_application(self.sa_alpha, app.id)

        db.session.rollback()
        self.assertIsNone(School.query.filter_by(email="rb_approve@test.com").first())
        self.assertIsNone(User.query.filter_by(email="rb_approve_p@test.com").first())
        self.assertIsNone(SchoolAccessCodeRedemption.query.filter_by(access_code_id=code["id"]).first())
        self.assertEqual(db.session.get(SchoolAccessCode, code["id"]).status, "RESERVED")
        self.assertEqual(db.session.get(SchoolRegistrationApplication, app.id).status, "PENDING")

    def test_07_http_revocation_matrix_and_redeemed_409(self):
        # ACTIVE code can be revoked (200)
        c_act = SchoolAccessCodeService.generate_access_code(self.sa_alpha)
        r1 = self.client.post(
            f"/api/admin/school-access-codes/{c_act['id']}/revoke",
            headers=self._auth(self.token_alpha),
            json={"reason": "No longer needed"},
        )
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.get_json()["status"], "REVOKED")

        # RESERVED code can be revoked (200); approving its pending app then returns 409
        c_res = SchoolAccessCodeService.generate_access_code(self.sa_alpha)
        app_res = SchoolRegistrationService.submit_application({
            "school_name": "HTTP Reserved Revoke School",
            "school_email": "http_res_rev@test.com",
            "school_phone": "08077770001",
            "school_address": "1 Rev Way",
            "applicant_name": "Rev P",
            "applicant_email": "http_res_rev_p@test.com",
            "applicant_phone": "08077770002",
            "verification_token": self._token("http_res_rev_p@test.com", c_res["code"]),
            "access_code": c_res["code"],
        })
        r2 = self.client.post(
            f"/api/admin/school-access-codes/{c_res['id']}/revoke",
            headers=self._auth(self.token_alpha),
            json={"reason": "Revoked during pending review"},
        )
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(r2.get_json()["status"], "REVOKED")

        r2_approve = self.client.post(
            f"/api/admin/school-registrations/{app_res.id}/approve",
            headers=self._auth(self.token_alpha),
        )
        self.assertEqual(r2_approve.status_code, 400)

        # REDEEMED code cannot be revoked (409)
        c_red = SchoolAccessCodeService.generate_access_code(self.sa_alpha)
        app_red = SchoolRegistrationService.submit_application({
            "school_name": "HTTP Redeemed School",
            "school_email": "http_redeemed@test.com",
            "school_phone": "08077770003",
            "school_address": "2 Red Way",
            "applicant_name": "Red P",
            "applicant_email": "http_redeemed_p@test.com",
            "applicant_phone": "08077770004",
            "verification_token": self._token("http_redeemed_p@test.com", c_red["code"]),
            "access_code": c_red["code"],
        })
        with patch("app.services.auth.school_registration_service.send_email", return_value=True):
            r_ok = self.client.post(
                f"/api/admin/school-registrations/{app_red.id}/approve",
                headers=self._auth(self.token_alpha),
            )
            self.assertEqual(r_ok.status_code, 200)

        r3 = self.client.post(
            f"/api/admin/school-access-codes/{c_red['id']}/revoke",
            headers=self._auth(self.token_alpha),
        )
        self.assertEqual(r3.status_code, 409)

    def test_08_http_issuer_scoping_and_resend_credentials(self):
        c_alpha = SchoolAccessCodeService.generate_access_code(self.sa_alpha)
        c_beta = SchoolAccessCodeService.generate_access_code(self.sa_beta)

        app_alpha = SchoolRegistrationService.submit_application({
            "school_name": "Scoped Alpha School",
            "school_email": "scoped_alpha@test.com",
            "school_phone": "08088880001",
            "school_address": "Alpha Way",
            "applicant_name": "Alpha P",
            "applicant_email": "scoped_alpha_p@test.com",
            "applicant_phone": "08088880002",
            "verification_token": self._token("scoped_alpha_p@test.com", c_alpha["code"]),
            "access_code": c_alpha["code"],
        })
        app_beta = SchoolRegistrationService.submit_application({
            "school_name": "Scoped Beta School",
            "school_email": "scoped_beta@test.com",
            "school_phone": "08088880003",
            "school_address": "Beta Way",
            "applicant_name": "Beta P",
            "applicant_email": "scoped_beta_p@test.com",
            "applicant_phone": "08088880004",
            "verification_token": self._token("scoped_beta_p@test.com", c_beta["code"]),
            "access_code": c_beta["code"],
        })

        # Listing only returns applications whose access code was issued by the caller
        list_a = self.client.get(
            "/api/admin/school-registrations",
            headers=self._auth(self.token_alpha),
        ).get_json()
        ids_a = [item["id"] for item in list_a["items"]]
        self.assertIn(app_alpha.id, ids_a)
        self.assertNotIn(app_beta.id, ids_a)

        # Cross-issuer detail, approve, reject all return 403
        self.assertEqual(
            self.client.get(
                f"/api/admin/school-registrations/{app_beta.id}",
                headers=self._auth(self.token_alpha),
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                f"/api/admin/school-registrations/{app_beta.id}/approve",
                headers=self._auth(self.token_alpha),
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                f"/api/admin/school-registrations/{app_beta.id}/reject",
                headers=self._auth(self.token_alpha),
                json={"rejection_reason": "Unauthorized attempt"},
            ).status_code,
            403,
        )

        # Approve app_beta by sa_beta, verify audit/provisioning links and terminal transition immutability
        with patch("app.services.auth.school_registration_service.send_email", return_value=True):
            r_approve_beta = self.client.post(
                f"/api/admin/school-registrations/{app_beta.id}/approve",
                headers=self._auth(self.token_beta),
            )
            self.assertEqual(r_approve_beta.status_code, 200)
            approve_data = r_approve_beta.get_json()

            app_beta_db = db.session.get(SchoolRegistrationApplication, app_beta.id)
            self.assertEqual(app_beta_db.reviewed_by_user_id, self.sa_beta.id)
            self.assertIsNotNone(app_beta_db.reviewed_at)
            self.assertEqual(app_beta_db.created_school_id, approve_data["school"]["id"])
            self.assertEqual(app_beta_db.created_principal_id, approve_data["principal"]["id"])

            # Approved application cannot be rejected or approved again (409)
            self.assertEqual(
                self.client.post(
                    f"/api/admin/school-registrations/{app_beta.id}/reject",
                    headers=self._auth(self.token_beta),
                    json={"rejection_reason": "Cannot reject approved"},
                ).status_code,
                409,
            )
            self.assertEqual(
                self.client.post(
                    f"/api/admin/school-registrations/{app_beta.id}/approve",
                    headers=self._auth(self.token_beta),
                ).status_code,
                409,
            )

            # Duplicate normalized school email against approved School returns 409
            c_dup_school = SchoolAccessCodeService.generate_access_code(self.sa_beta)
            tok_dup_school = self._token("dup_approved_p@test.com", c_dup_school["code"])
            self.assertEqual(
                self.client.post(
                    "/api/school-registrations/apply",
                    json={
                        "school_name": "Duplicate Approved Email School",
                        "school_email": "  SCOPED_BETA@TEST.COM  ",
                        "school_phone": "08088880099",
                        "school_address": "Dup Way",
                        "applicant_name": "Dup P",
                        "applicant_email": "dup_approved_p@test.com",
                        "applicant_phone": "08088880098",
                        "verification_token": tok_dup_school,
                        "access_code": c_dup_school["code"],
                    },
                ).status_code,
                409,
            )

            self.assertEqual(
                self.client.post(
                    f"/api/admin/school-registrations/{app_beta.id}/resend-credentials",
                    headers=self._auth(self.token_alpha),
                ).status_code,
                403,
            )
            self.assertEqual(
                self.client.post(
                    f"/api/admin/school-registrations/{app_beta.id}/resend-credentials",
                    headers=self._auth(self.token_beta),
                ).status_code,
                200,
            )

    def test_09_rejection_integrity_guards(self):
        """
        reject_application() must require an ACTIVE reservation matching linked_code
        and raise ConflictError + rollback on missing, wrong-code, RELEASED, or CONVERTED reservations.
        """
        # 1. Missing reservation
        c_miss = SchoolAccessCodeService.generate_access_code(self.sa_alpha)
        app_miss = SchoolRegistrationService.submit_application({
            "school_name": "Missing Res School",
            "school_email": "miss_res@test.com",
            "school_phone": "08099990001",
            "school_address": "1 Miss St",
            "applicant_name": "Miss P",
            "applicant_email": "miss_res_p@test.com",
            "applicant_phone": "08099990002",
            "verification_token": self._token("miss_res_p@test.com", c_miss["code"]),
            "access_code": c_miss["code"],
        })
        SchoolAccessCodeReservation.query.filter_by(application_id=app_miss.id).delete()
        db.session.commit()

        with self.assertRaises(ConflictError):
            SchoolRegistrationService.reject_application(self.sa_alpha, app_miss.id, "No reservation")
        db.session.expire_all()
        self.assertEqual(db.session.get(SchoolRegistrationApplication, app_miss.id).status, "PENDING")
        self.assertEqual(db.session.get(SchoolAccessCode, c_miss["id"]).status, "RESERVED")

        # 2. Reservation linked to another access_code_id
        c_other = SchoolAccessCodeService.generate_access_code(self.sa_alpha)
        app_bad_res = SchoolRegistrationService.submit_application({
            "school_name": "Wrong Code Res School",
            "school_email": "wrong_code_res@test.com",
            "school_phone": "08099990003",
            "school_address": "2 Miss St",
            "applicant_name": "Wrong P",
            "applicant_email": "wrong_code_res_p@test.com",
            "applicant_phone": "08099990004",
            "verification_token": self._token("wrong_code_res_p@test.com", c_other["code"]),
            "access_code": c_other["code"],
        })
        db.session.execute(db.text("PRAGMA foreign_keys=OFF"))
        db.session.execute(
            db.text(
                "UPDATE school_access_code_reservations SET access_code_id = :bad_id WHERE application_id = :app_id"
            ),
            {"bad_id": c_miss["id"], "app_id": app_bad_res.id},
        )
        db.session.commit()
        db.session.execute(db.text("PRAGMA foreign_keys=ON"))

        with self.assertRaises(ConflictError):
            SchoolRegistrationService.reject_application(self.sa_alpha, app_bad_res.id, "Wrong code")
        db.session.expire_all()
        self.assertEqual(db.session.get(SchoolRegistrationApplication, app_bad_res.id).status, "PENDING")
        self.assertEqual(db.session.get(SchoolAccessCode, c_other["id"]).status, "RESERVED")

        # 3. Already RELEASED reservation on a PENDING application
        c_rel = SchoolAccessCodeService.generate_access_code(self.sa_alpha)
        app_rel = SchoolRegistrationService.submit_application({
            "school_name": "Released Res School",
            "school_email": "rel_res@test.com",
            "school_phone": "08099990005",
            "school_address": "3 Miss St",
            "applicant_name": "Rel P",
            "applicant_email": "rel_res_p@test.com",
            "applicant_phone": "08099990006",
            "verification_token": self._token("rel_res_p@test.com", c_rel["code"]),
            "access_code": c_rel["code"],
        })
        res_rel = SchoolAccessCodeReservation.query.filter_by(application_id=app_rel.id).first()
        res_rel.status = SchoolAccessCodeReservation.STATUS_RELEASED
        res_rel.released_at = datetime.now(timezone.utc)
        db.session.commit()

        with self.assertRaises(ConflictError):
            SchoolRegistrationService.reject_application(self.sa_alpha, app_rel.id, "Already released")
        db.session.expire_all()
        self.assertEqual(db.session.get(SchoolRegistrationApplication, app_rel.id).status, "PENDING")
        self.assertEqual(db.session.get(SchoolAccessCodeReservation, res_rel.id).status, "RELEASED")

        # 4. CONVERTED reservation on a PENDING application
        c_conv = SchoolAccessCodeService.generate_access_code(self.sa_alpha)
        app_conv = SchoolRegistrationService.submit_application({
            "school_name": "Converted Res School",
            "school_email": "conv_res@test.com",
            "school_phone": "08099990007",
            "school_address": "4 Miss St",
            "applicant_name": "Conv P",
            "applicant_email": "conv_res_p@test.com",
            "applicant_phone": "08099990008",
            "verification_token": self._token("conv_res_p@test.com", c_conv["code"]),
            "access_code": c_conv["code"],
        })
        res_conv = SchoolAccessCodeReservation.query.filter_by(application_id=app_conv.id).first()
        res_conv.status = SchoolAccessCodeReservation.STATUS_CONVERTED
        res_conv.converted_at = datetime.now(timezone.utc)
        db.session.commit()

        with self.assertRaises(ConflictError):
            SchoolRegistrationService.reject_application(self.sa_alpha, app_conv.id, "Already converted")
        db.session.expire_all()
        self.assertEqual(db.session.get(SchoolRegistrationApplication, app_conv.id).status, "PENDING")
        self.assertEqual(db.session.get(SchoolAccessCodeReservation, res_conv.id).status, "CONVERTED")

    @patch("app.services.auth.verification_service.send_email", return_value=True)
    @patch("app.services.auth.school_registration_service.send_email", return_value=True)
    def test_10_public_enumeration_across_all_registration_entry_points(self, mock_app_email, mock_vc_email):
        """
        All 7 unavailable access-code states (unknown, reserved, redeemed, revoked, expired,
        inactive issuer, non-SUPER_ADMIN issuer) return the identical non-enumerating
        ValueError('Invalid or ineligible access code.') / HTTP 400 across:
        - send_applicant_verification_code()
        - verify_applicant_email()
        - submit_application()
        """
        expected_msg = "Invalid or ineligible access code."

        # 1. Reserved
        c_reserved = SchoolAccessCodeService.generate_access_code(self.sa_alpha)
        SchoolRegistrationService.submit_application({
            "school_name": "Enum Reserved Sch",
            "school_email": "enum_reserved_sch@test.com",
            "school_phone": "08011119001",
            "school_address": "1 St",
            "applicant_name": "ER",
            "applicant_email": "enum_reserved_p@test.com",
            "applicant_phone": "08011119002",
            "verification_token": self._token("enum_reserved_p@test.com", c_reserved["code"]),
            "access_code": c_reserved["code"],
        })

        # 2. Redeemed
        c_redeemed = SchoolAccessCodeService.generate_access_code(self.sa_alpha)
        app_red = SchoolRegistrationService.submit_application({
            "school_name": "Enum Redeemed Sch",
            "school_email": "enum_redeemed_sch@test.com",
            "school_phone": "08011119003",
            "school_address": "2 St",
            "applicant_name": "ERed",
            "applicant_email": "enum_redeemed_p@test.com",
            "applicant_phone": "08011119004",
            "verification_token": self._token("enum_redeemed_p@test.com", c_redeemed["code"]),
            "access_code": c_redeemed["code"],
        })
        SchoolRegistrationService.approve_application(self.sa_alpha, app_red.id)

        # 3. Revoked
        c_revoked = SchoolAccessCodeService.generate_access_code(self.sa_alpha)
        SchoolAccessCodeService.revoke_access_code(self.sa_alpha, c_revoked["id"])

        # 4. Expired
        c_expired = SchoolAccessCodeService.generate_access_code(self.sa_alpha, expires_in_days=1)
        db.session.get(SchoolAccessCode, c_expired["id"]).expires_at = datetime.now(timezone.utc) - timedelta(minutes=2)
        db.session.commit()

        # 5. Inactive issuer & 6. Non-SUPER_ADMIN issuer
        sa_role = Role.query.filter_by(name="SUPER_ADMIN").first()
        pw = generate_password_hash("TempPass123!")
        sa_inactive = User(full_name="Inact", email="enum_inact_sa@test.com", school_id=None, password_hash=pw, is_active=True)
        sa_demoted = User(full_name="Dem", email="enum_dem_sa@test.com", school_id=None, password_hash=pw, is_active=True)
        db.session.add_all([sa_inactive, sa_demoted])
        db.session.flush()
        ur_i = UserRole(user_id=sa_inactive.id, role_id=sa_role.id, school_id=None)
        ur_d = UserRole(user_id=sa_demoted.id, role_id=sa_role.id, school_id=None)
        db.session.add_all([ur_i, ur_d])
        db.session.commit()

        c_inact = SchoolAccessCodeService.generate_access_code(sa_inactive)
        c_dem = SchoolAccessCodeService.generate_access_code(sa_demoted)
        sa_inactive.is_active = False
        db.session.delete(ur_d)
        db.session.commit()

        scenarios = [
            ("ACADEMIXHIVE-XXXX-YYYY-ZZZZ-2345", 999999),
            (c_reserved["code"], c_reserved["id"]),
            (c_redeemed["code"], c_redeemed["id"]),
            (c_revoked["code"], c_revoked["id"]),
            (c_expired["code"], c_expired["id"]),
            (c_inact["code"], c_inact["id"]),
            (c_dem["code"], c_dem["id"]),
        ]

        for idx, (raw_code, code_id) in enumerate(scenarios):
            em = f"enum_probe_{idx}@test.com"
            with self.assertRaises(ValueError) as ctx_send:
                SchoolRegistrationService.send_applicant_verification_code(em, raw_code)
            self.assertNotIsInstance(ctx_send.exception, ConflictError)
            self.assertEqual(str(ctx_send.exception), expected_msg)

            otp_v = self._otp(em)
            with self.assertRaises(ValueError) as ctx_ver:
                SchoolRegistrationService.verify_applicant_email(em, raw_code, otp_v)
            self.assertNotIsInstance(ctx_ver.exception, ConflictError)
            self.assertEqual(str(ctx_ver.exception), expected_msg)

            tok_sub = self._mint_token_direct(f"enum_sub_{idx}@test.com", code_id)
            res_sub = self.client.post(
                "/api/school-registrations/apply",
                json={
                    "school_name": f"Enum Sch {idx}",
                    "school_email": f"enum_sch_{idx}@test.com",
                    "school_phone": f"0801119900{idx}",
                    "school_address": f"{idx} Enum Way",
                    "applicant_name": f"Enum App {idx}",
                    "applicant_email": f"enum_sub_{idx}@test.com",
                    "applicant_phone": f"0801119910{idx}",
                    "verification_token": tok_sub,
                    "access_code": raw_code,
                },
            )
            self.assertEqual(res_sub.status_code, 400)
            self.assertEqual(res_sub.get_json()["error"], expected_msg)

    def test_11_applicant_otp_dynamic_expiry_and_post_commit_email_failure_logging(self):
        """
        Verify applicant verification email derives expiry text dynamically from
        VERIFICATION_CODE_EXPIRES_MINUTES, approval & resend remain atomic/persisted
        on EmailDeliveryError, and failure logs emit IDs rather than raw email PII.
        """
        from app.integrations.ses import EmailDeliveryError

        gen = SchoolAccessCodeService.generate_access_code(self.sa_alpha, expires_in_days=7)
        app_email = "principal_email_failure_audit@school.edu"

        orig_expiry = self.app.config.get("VERIFICATION_CODE_EXPIRES_MINUTES")
        self.app.config["VERIFICATION_CODE_EXPIRES_MINUTES"] = 20
        try:
            with patch("app.services.auth.verification_service.send_email") as mock_vc_send:
                mock_vc_send.return_value = True
                self.assertTrue(
                    SchoolRegistrationService.send_applicant_verification_code(
                        applicant_email=app_email,
                        access_code=gen["code"],
                    )
                )
                kwargs = mock_vc_send.call_args[1]
                self.assertIn("20 minutes", kwargs["text_body"])
                self.assertIn("20 minutes", kwargs["html_body"])
        finally:
            if orig_expiry is not None:
                self.app.config["VERIFICATION_CODE_EXPIRES_MINUTES"] = orig_expiry
            else:
                self.app.config.pop("VERIFICATION_CODE_EXPIRES_MINUTES", None)

        tok = self._mint_token_direct(app_email, gen["id"])
        app_obj = SchoolRegistrationService.submit_application({
            "school_name": "Resilience Audit Academy",
            "school_email": "school_resilience_audit@school.edu",
            "school_phone": "08012345678",
            "school_address": "10 Audit Street",
            "applicant_name": "Adaeze Obi",
            "applicant_email": app_email,
            "applicant_phone": "08087654321",
            "verification_token": tok,
            "access_code": gen["code"],
        })

        # Post-commit email failure on approve_application leaves provisioning intact & omits PII from logs
        with patch(
            "app.services.auth.school_registration_service.send_email",
            side_effect=EmailDeliveryError("Email delivery rate limit exceeded."),
        ):
            with self.assertLogs("app.services.auth.school_registration_service", level="WARNING") as app_logs:
                res_app = SchoolRegistrationService.approve_application(self.sa_alpha, app_obj.id)
            self.assertTrue(res_app["approval_committed"])
            self.assertFalse(res_app["email_sent"])
            self.assertTrue(res_app["metadata_persisted"])
            self.assertEqual(res_app["email_error"], "Email delivery failed.")
            self.assertIsNotNone(res_app["school"].id)
            self.assertIsNotNone(res_app["principal"].id)
            log_text = " ".join(app_logs.output)
            self.assertIn(f"application_id={app_obj.id}", log_text)
            self.assertNotIn(app_email, log_text)

            # Credential resend failure preserves password update & omits PII from logs
            with self.assertLogs("app.services.auth.school_registration_service", level="WARNING") as res_logs:
                res_resend = SchoolRegistrationService.resend_credentials(self.sa_alpha, app_obj.id)
            self.assertTrue(res_resend["password_updated"])
            self.assertFalse(res_resend["email_sent"])
            self.assertTrue(res_resend["metadata_persisted"])
            self.assertEqual(res_resend["email_error"], "Email delivery failed.")
            resend_log_text = " ".join(res_logs.output)
            self.assertIn(f"application_id={app_obj.id}", resend_log_text)
            self.assertNotIn(app_email, resend_log_text)


if __name__ == "__main__":
    unittest.main()
