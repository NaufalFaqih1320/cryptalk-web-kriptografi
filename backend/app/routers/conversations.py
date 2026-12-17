from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from app.database import get_db
from app.dependencies import get_current_user
from app.models import User, Conversation, ConversationMember, Message, StoredFile
from app.schemas import ConversationCreate, ConversationResponse, MessageCreate, MessageResponse
from app.audit import record_audit

router = APIRouter(tags=["Conversations"])

def ensure_member(db: Session, conversation_id: int, user_id: int):
    member = db.query(ConversationMember).filter_by(
        conversation_id=conversation_id, user_id=user_id
    ).first()
    if member is None:
        raise HTTPException(status_code=404, detail="Percakapan tidak ditemukan")

def build_message_response(db: Session, message: Message):
    response = MessageResponse.model_validate(message)

    if message.file_id is not None:
        stored_file = db.query(StoredFile).filter_by(
            id=message.file_id
        ).first()

        if stored_file is not None:
            response = response.model_copy(
                update={
                    "file_name": stored_file.original_name,
                    "file_size": stored_file.size_bytes,
                }
            )

    return response

@router.post("/conversations", response_model=ConversationResponse, status_code=201)
def create_conversation(
    payload: ConversationCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    member_ids = set(payload.member_ids)
    member_ids.add(current_user.id)
    users = db.query(User).filter(User.id.in_(member_ids), User.is_active.is_(True)).all()
    if len(users) != len(member_ids):
        raise HTTPException(status_code=400, detail="Ada anggota yang tidak ditemukan atau tidak aktif")
    conversation = Conversation(title=payload.title, created_by=current_user.id)
    db.add(conversation)
    db.flush()
    for uid in member_ids:
        db.add(ConversationMember(conversation_id=conversation.id, user_id=uid))
    record_audit(db, current_user.id, "CONVERSATION_CREATED", f"conversation_id={conversation.id}")
    db.commit()
    db.refresh(conversation)
    return conversation

@router.get("/conversations", response_model=list[ConversationResponse])
def list_conversations(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return (
        db.query(Conversation)
        .join(ConversationMember)
        .filter(ConversationMember.user_id == current_user.id)
        .order_by(Conversation.created_at.desc())
        .all()
    )

@router.post(
    "/conversations/{conversation_id}/messages",
    response_model=MessageResponse,
    status_code=status.HTTP_201_CREATED,
)
def send_message(
    conversation_id: int,
    payload: MessageCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    ensure_member(db, conversation_id, current_user.id)
    if payload.kind == "file":
        shared_file = db.query(StoredFile).filter_by(
            id=payload.file_id,
            owner_id=current_user.id,
            kind="file",
            conversation_id=conversation_id,
        ).first()

        if shared_file is None:
            raise HTTPException(
                status_code=400,
                detail="Berkas tidak valid atau bukan milik pengirim untuk percakapan ini",
            )
    if payload.kind == "stego":
        image = db.query(StoredFile).filter_by(id=payload.file_id).first()
        if (
            image is None
            or image.kind != "stego"
            or image.conversation_id != conversation_id
            or image.owner_id != current_user.id
        ):
            raise HTTPException(status_code=400, detail="Citra stego tidak valid untuk percakapan ini")
    message = Message(
        conversation_id=conversation_id,
        sender_id=current_user.id,
        kind=payload.kind,
        file_id=payload.file_id,
        ciphertext=payload.ciphertext,
        nonce=payload.nonce,
        auth_tag=payload.auth_tag,
        algorithm=payload.algorithm,
    )
    db.add(message)
    record_audit(db, current_user.id, "ENCRYPTED_MESSAGE_STORED", f"conversation_id={conversation_id} kind={payload.kind}")
    db.commit()
    db.refresh(message)
    return build_message_response(db, message)

@router.get(
    "/conversations/{conversation_id}/messages",
    response_model=list[MessageResponse],
)
@router.get(
    "/conversations/{conversation_id}/messages",
    response_model=list[MessageResponse],
)
def get_messages(
    conversation_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    ensure_member(db, conversation_id, current_user.id)

    messages = (
        db.query(Message)
        .filter(Message.conversation_id == conversation_id)
        .order_by(Message.created_at.asc())
        .all()
    )

    return [
        build_message_response(db, message)
        for message in messages
    ]