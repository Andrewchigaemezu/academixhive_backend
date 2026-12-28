from app.services.academic.class_service import SchoolClassService
from app.services.academic.class_subject_offering_service import (
    ClassSubjectOfferingService,
)
from app.services.academic.form_teacher_service import FormTeacherService
from app.services.academic.school_service import SchoolService
from app.services.academic.score_entry_control_lock_service import (
    ScoreEntryControlLockService,
)
from app.services.academic.score_entry_suspension_service import (
    ScoreEntrySuspensionService,
)
from app.services.academic.session_service import AcademicSessionService
from app.services.academic.student_placement_service import StudentPlacementService
from app.services.academic.student_service import StudentService
from app.services.academic.student_subject_score_history_service import (
    StudentSubjectScoreHistoryService,
)
from app.services.academic.student_subject_score_service import (
    StudentSubjectScoreService,
)
from app.services.academic.subject_service import SubjectService
from app.services.academic.subject_teacher_service import SubjectTeacherService
from app.services.academic.teacher_service import TeacherService
from app.services.academic.term_service import AcademicTermService

__all__ = [
    "AcademicSessionService",
    "AcademicTermService",
    "ClassSubjectOfferingService",
    "FormTeacherService",
    "SchoolClassService",
    "SchoolService",
    "ScoreEntryControlLockService",
    "ScoreEntrySuspensionService",
    "StudentPlacementService",
    "StudentService",
    "StudentSubjectScoreHistoryService",
    "StudentSubjectScoreService",
    "SubjectService",
    "SubjectTeacherService",
    "TeacherService",
]
