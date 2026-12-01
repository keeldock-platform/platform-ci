"""Selection adapters for existing confined source execution."""

from .macos import run as run_macos, validate as validate_macos, check_full_commands
from .publication import diagnostic, finish, publication as publication_identity
from .binding import target_map, validate_map_blob
from .feedback import validate as validate_feedback, payload as feedback_payload
from .feedback import full_payload as feedback_full_payload
