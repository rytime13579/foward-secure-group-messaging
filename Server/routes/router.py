from fastapi import APIRouter

from . import (
    attachments, browser_auth, browser_live, groups, history_pairing, history_pairing_socket,
    invitations, membership, messages, people, personal_history, registrations, users, voice,
)

router = APIRouter(prefix="/api")
router.include_router(users.router, prefix="/users")
router.include_router(groups.router, prefix="/groups")
router.include_router(messages.router, prefix="/groups")
router.include_router(attachments.router, prefix="/groups")
router.include_router(registrations.router)
router.include_router(invitations.router)
router.include_router(membership.router)
router.include_router(browser_auth.router)
router.include_router(people.router)
router.include_router(browser_live.router)
router.include_router(history_pairing.router)
router.include_router(history_pairing_socket.router)
router.include_router(personal_history.router)
router.include_router(voice.router)
