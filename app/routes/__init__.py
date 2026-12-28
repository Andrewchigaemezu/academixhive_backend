from app.routes.health_routes import health_bp
from app.routes.auth_routes import auth_bp
from app.routes.academic_session_routes import academic_session_bp
from app.routes.academic_term_routes import academic_term_bp
from app.routes.academic_class_routes import academic_class_bp
from app.routes.academic_subject_routes import academic_subject_bp
from app.routes.form_teacher_routes import form_teacher_bp
from app.routes.school_routes import school_bp
from app.routes.student_routes import student_bp
from app.routes.subject_teacher_routes import subject_teacher_bp
from app.routes.class_subject_offering_routes import class_subject_offering_bp
from app.routes.result_configuration_routes import result_configuration_bp
from app.routes.student_subject_score_routes import student_subject_score_bp
from app.routes.student_subject_score_history_routes import (
    student_subject_score_history_bp,
)
from app.routes.psychomotor_skill_routes import psychomotor_skill_bp
from app.routes.student_psychomotor_evaluation_routes import student_psychomotor_evaluation_bp
from app.routes.teacher_routes import teacher_bp
from app.routes.result_routes import result_bp
from app.routes.student_placement_routes import student_placement_bp
from app.routes.score_entry_suspension_routes import score_entry_suspension_bp
from app.routes.user_routes import user_bp
from app.routes.scratch_card_routes import scratch_card_bp
from app.routes.public_result_routes import public_result_bp
from app.routes.school_registration_routes import school_registration_bp

__all__ = [
    "health_bp",
    "auth_bp",
    "academic_session_bp",
    "academic_term_bp",
    "academic_class_bp",
    "academic_subject_bp",
    "class_subject_offering_bp",
    "form_teacher_bp",
    "school_bp",
    "student_bp",
    "subject_teacher_bp",
    "result_configuration_bp",
    "student_subject_score_bp",
    "student_subject_score_history_bp",
    "psychomotor_skill_bp",
    "student_psychomotor_evaluation_bp",
    "teacher_bp",
    "result_bp",
    "student_placement_bp",
    "score_entry_suspension_bp",
    "user_bp",
    "scratch_card_bp",
    "public_result_bp",
    "school_registration_bp",
]



