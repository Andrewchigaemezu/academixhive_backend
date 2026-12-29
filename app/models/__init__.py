from app.models.school import School
from app.models.user import User
from app.models.verification_code import VerificationCode, VerificationPurpose
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.permission import Permission
from app.models.user_role import UserRole
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.school_class import SchoolClass
from app.models.student import Student
from app.models.student_enrollment import StudentEnrollment
from app.models.student_term_placement import StudentTermPlacement
from app.models.subject import Subject
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.form_teacher_assignment import FormTeacherAssignment
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.school_result_configuration import SchoolResultConfiguration
from app.models.result_grading_band import ResultGradingBand
from app.models.student_subject_score import StudentSubjectScore
from app.models.psychomotor_skill import PsychomotorSkill
from app.models.result_computation_run import ResultComputationRun
from app.models.result_computation_run_grading_band import ResultComputationRunGradingBand
from app.models.student_term_result import StudentTermResult
from app.models.student_subject_result import StudentSubjectResult
from app.models.score_entry_suspension import ScoreEntrySuspension
from app.models.student_psychomotor_evaluation import StudentPsychomotorEvaluation
from app.models.student_subject_score_audit import StudentSubjectScoreAudit
from app.models.scratch_card import ScratchCard
from app.models.school_registration_application import SchoolRegistrationApplication
from app.models.school_access_code import (
    SchoolAccessCode,
    SchoolAccessCodeRedemption,
    SchoolAccessCodeReservation,
)

