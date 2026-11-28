from fastapi import FastAPI, HTTPException, Depends, Header, UploadFile, File
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
class CommunityRequest(BaseModel):
    report_type: str
    indicator: str
    description: str
from typing import Optional
from pathlib import Path
from io import BytesIO
from dotenv import load_dotenv
import json, re, csv
import logging
import os

# Load environment variables from project root
load_dotenv(Path(__file__).resolve().parent.parent / ".env")

# Logger for chatbot
logger = logging.getLogger("scamsathi.chat")

from .database import connect, init_db
from .security import hash_password, verify_password, create_token, read_token
from .scanner import analyze_text, analyze_url

BASE = Path(__file__).resolve().parent
app = FastAPI(title="ScamSathi AI", version="1.0.0", description="Multilingual digital fraud awareness and analysis prototype")
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")

@app.on_event("startup")
def startup(): init_db()

class Register(BaseModel):
    name: str
    email: str
    password: str
class Login(BaseModel):
    email: str
    password: str
class ScanRequest(BaseModel):
    scan_type: str
    content: str
class CommunityRequest(BaseModel):
    report_type: str
    indicator: str
    description: str
class ChatRequest(BaseModel):
    message: str
    history: Optional[list[dict]] = None

def current_user(authorization: Optional[str] = Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Please sign in to continue")
    payload = read_token(authorization[7:])
    if not payload: raise HTTPException(401, "Session expired. Please sign in again")
    with connect() as con:
        row = con.execute("SELECT id,name,email,role FROM users WHERE id=?", (payload["uid"],)).fetchone()
    if not row: raise HTTPException(401, "User account not found")
    return dict(row)

@app.get("/", response_class=HTMLResponse)
def home(): return (BASE / "static" / "index.html").read_text(encoding="utf-8")

@app.get("/api/health")
def health(): return {"status":"ok", "product":"ScamSathi AI", "version":"1.0.0"}

@app.post("/api/auth/register")
def register(body: Register):
    if len(body.name.strip()) < 2: raise HTTPException(400,"Enter your name")
    if not re.match(r"^[^\s@]+@[^\s@]+\.[^\s@]+$", body.email): raise HTTPException(400,"Enter a valid email")
    if len(body.password) < 8: raise HTTPException(400,"Password must contain at least 8 characters")
    digest,salt = hash_password(body.password)
    try:
        with connect() as con:
            cur=con.execute("INSERT INTO users(name,email,password_hash,salt) VALUES(?,?,?,?)",(body.name.strip(),body.email.lower(),digest,salt))
            uid=cur.lastrowid
    except Exception: raise HTTPException(409,"An account with this email may already exist")
    return {"token":create_token(uid,"user"),"user":{"id":uid,"name":body.name.strip(),"email":body.email.lower(),"role":"user"}}

@app.post("/api/auth/login")
def login(body: Login):
    with connect() as con: row=con.execute("SELECT * FROM users WHERE email=?",(body.email.lower(),)).fetchone()
    if not row or not verify_password(body.password,row["password_hash"],row["salt"]): raise HTTPException(401,"Incorrect email or password")
    return {"token":create_token(row["id"],row["role"]),"user":{"id":row["id"],"name":row["name"],"email":row["email"],"role":row["role"]}}

@app.get("/api/auth/me")
def me(user=Depends(current_user)): return {"user":user}
@app.post("/api/chat")
def chat(body: ChatRequest, user=Depends(current_user)):

    message = body.message.strip()

    if not message:
        raise HTTPException(400, "Please enter a message")

    if len(message) > 4000:
        raise HTTPException(413, "Message is too long")

    api_key = os.getenv("GEMINI_API_KEY")

    if not api_key:
        raise HTTPException(503, "Gemini API key is not configured")

    try:
        from google import genai

        client = genai.Client(api_key=api_key)

        conversation = []

        # Include recent conversation context.
        for item in (body.history or [])[-10:]:
            role = item.get("role")
            content = str(item.get("content", ""))[:4000]

            if role == "user":
                conversation.append("User: " + content)

            elif role == "model":
                conversation.append("Assistant: " + content)

        conversation.append("User: " + message)

        prompt = """
You are ScamSathi AI, an Indian digital cybersecurity
and fraud awareness assistant.

Your responsibilities:
1. Explain online scams and cybersecurity risks.
2. Help users identify phishing, UPI fraud, fake
   websites, impersonation and social engineering.
3. Give clear, practical, step-by-step safety advice.
4. Support English, Hindi and Telugu.
5. Understand follow-up questions using conversation history.
6. Never ask users to reveal actual passwords, OTPs,
   ATM PINs, CVVs or banking credentials.
7. Never claim that a website or message is definitely
   safe without reliable verification.
8. For suspected Indian financial fraud, advise users
   to contact their bank immediately, call 1930 and
   report at cybercrime.gov.in.
9. Use simple language suitable for ordinary users.
10. If someone shares an ATM PIN, advise them to contact
    their bank immediately and block or change the PIN
    through official banking channels.

Conversation:
""" + "\n".join(conversation)

        response = client.models.generate_content(
            model=os.getenv("GEMINI_MODEL", "gemini-2.5-flash"),
            contents=prompt
        )

        answer = response.text

        if not answer:
            raise ValueError("Gemini returned an empty response")

        return {"reply": answer}

    except HTTPException:
        raise

    except Exception:
        logger.exception("Gemini chatbot request failed")
        raise HTTPException(
            502,
            "AI assistant could not generate a response. Check server logs."
        )


@app.post("/api/scan")
def scan(body: ScanRequest, user=Depends(current_user)):
    content=body.content.strip()
    if not content: raise HTTPException(400,"Enter content to analyse")
    if len(content)>12000: raise HTTPException(413,"Input is too long. Limit: 12,000 characters")
    if body.scan_type=="url": result=analyze_url(content)
    elif body.scan_type in ("message","screenshot","audio"): result=analyze_text(content)
    else: raise HTTPException(400,"Unsupported scan type")
    preview=content[:180]
    with connect() as con:
        cur=con.execute("INSERT INTO scans(user_id,scan_type,input_preview,risk_score,risk_level,verdict,findings,recommendation) VALUES(?,?,?,?,?,?,?,?)",(user["id"],body.scan_type,preview,result["risk_score"],result["risk_level"],result["verdict"],json.dumps(result["findings"]),result["recommendation"]))
        result["scan_id"]=cur.lastrowid
    return result

@app.post("/api/scan/image")
async def scan_image(file: UploadFile=File(...), user=Depends(current_user)):
    if file.content_type not in ("image/png","image/jpeg","image/webp"): raise HTTPException(415,"Upload a PNG, JPG or WEBP image")
    data=await file.read()
    if len(data)>5*1024*1024: raise HTTPException(413,"Image must be smaller than 5 MB")
    extracted=""
    try:
        from PIL import Image
        import pytesseract
        pytesseract.pytesseract.tesseract_cmd = r"C:\Program Files\Tesseract-OCR\tesseract.exe"
        image=Image.open(BytesIO(data))
        extracted=pytesseract.image_to_string(image)
    except ImportError:
        raise HTTPException(501,"OCR is not installed. Use the text scanner or install the optional OCR dependencies described in README.")
    except Exception as e:
        raise HTTPException(422,"Could not read image. Optional OCR engine may not be installed: "+str(e)[:120])
    if not extracted.strip(): raise HTTPException(422,"No readable text was detected in this image")
    result=analyze_text(extracted)
    with connect() as con:
        cur=con.execute("INSERT INTO scans(user_id,scan_type,input_preview,risk_score,risk_level,verdict,findings,recommendation) VALUES(?,?,?,?,?,?,?,?)",(user["id"],"screenshot",file.filename or "Uploaded image",result["risk_score"],result["risk_level"],result["verdict"],json.dumps(result["findings"]),result["recommendation"]))
        result["scan_id"]=cur.lastrowid
    result["extracted_text"]=extracted[:3000]
    return result

@app.post("/api/scan/qr")
async def scan_qr(file: UploadFile=File(...), user=Depends(current_user)):
    data=await file.read()
    if len(data)>5*1024*1024: raise HTTPException(413,"Image must be smaller than 5 MB")
    try:
        import cv2, numpy as np
        arr=np.frombuffer(data,np.uint8); img=cv2.imdecode(arr,cv2.IMREAD_COLOR)
        detector=cv2.QRCodeDetector(); value,_,_=detector.detectAndDecode(img)
    except ImportError: raise HTTPException(501,"QR decoder optional dependencies are missing. Install opencv-python and numpy.")
    if not value: raise HTTPException(422,"No QR code could be decoded from this image")
    result=analyze_url(value) if value.lower().startswith(("http://","https://","www.")) else analyze_text(value)
    with connect() as con:
        cur=con.execute("INSERT INTO scans(user_id,scan_type,input_preview,risk_score,risk_level,verdict,findings,recommendation) VALUES(?,?,?,?,?,?,?,?)",(user["id"],"qr",value[:180],result["risk_score"],result["risk_level"],result["verdict"],json.dumps(result["findings"]),result["recommendation"]))
        result["scan_id"]=cur.lastrowid
    result["decoded_content"]=value
    return result

@app.get("/api/history")
def history(user=Depends(current_user)):
    with connect() as con: rows=con.execute("SELECT id,scan_type,input_preview,risk_score,risk_level,verdict,created_at FROM scans WHERE user_id=? ORDER BY id DESC LIMIT 100",(user["id"],)).fetchall()
    return {"items":[dict(r) for r in rows]}

@app.get("/api/dashboard")
def dashboard(user=Depends(current_user)):
    with connect() as con:
        total=con.execute("SELECT COUNT(*) n FROM scans WHERE user_id=?",(user["id"],)).fetchone()["n"]
        high=con.execute("SELECT COUNT(*) n FROM scans WHERE user_id=? AND risk_level='High'",(user["id"],)).fetchone()["n"]
        medium=con.execute("SELECT COUNT(*) n FROM scans WHERE user_id=? AND risk_level='Medium'",(user["id"],)).fetchone()["n"]
        low=con.execute("SELECT COUNT(*) n FROM scans WHERE user_id=? AND risk_level='Low'",(user["id"],)).fetchone()["n"]
        recent=con.execute("SELECT id,scan_type,input_preview,risk_score,risk_level,verdict,created_at FROM scans WHERE user_id=? ORDER BY id DESC LIMIT 6",(user["id"],)).fetchall()
        reports=con.execute("SELECT COUNT(*) n FROM community_reports WHERE user_id=?",(user["id"],)).fetchone()["n"]
    return {"total":total,"high":high,"medium":medium,"low":low,"reports":reports,"recent":[dict(r) for r in recent]}

@app.post("/api/community")
def community(body: CommunityRequest,user=Depends(current_user)):
    if len(body.indicator.strip())<3 or len(body.description.strip())<8: raise HTTPException(400,"Please provide an indicator and a short description")
    with connect() as con:
        cur=con.execute("INSERT INTO community_reports(user_id,report_type,indicator,description) VALUES(?,?,?,?)",(user["id"],body.report_type,body.indicator.strip()[:500],body.description.strip()[:1500]))
    return {"id":cur.lastrowid,"status":"Under review","message":"Report saved to your community report history."}

@app.get("/api/community")
def community_list(user=Depends(current_user)):
    with connect() as con: rows=con.execute("SELECT id,report_type,indicator,description,status,created_at FROM community_reports WHERE user_id=? ORDER BY id DESC LIMIT 50",(user["id"],)).fetchall()
    return {"items":[dict(r) for r in rows]}

@app.get("/api/report/{scan_id}.pdf")
def pdf_report(scan_id:int,user=Depends(current_user)):
    with connect() as con: row=con.execute("SELECT * FROM scans WHERE id=? AND user_id=?",(scan_id,user["id"])).fetchone()
    if not row: raise HTTPException(404,"Scan not found")
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer,Table,TableStyle
        from reportlab.lib import colors
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib.units import mm
        buff=BytesIO(); doc=SimpleDocTemplate(buff,pagesize=A4,rightMargin=18*mm,leftMargin=18*mm,topMargin=18*mm,bottomMargin=18*mm)
        styles=getSampleStyleSheet(); story=[Paragraph("ScamSathi AI – Security Scan Report",styles["Title"]),Spacer(1,10)]
        story.append(Paragraph(f"Scan #{row['id']} | {row['created_at']} | {row['scan_type'].title()}",styles["Normal"]))
        story.append(Spacer(1,12))
        data=[["Risk score",f"{row['risk_score']}/100"],["Risk level",row['risk_level']],["Assessment",row['verdict']],["Analysed input",row['input_preview']]]
        table=Table(data,colWidths=[40*mm,125*mm]); table.setStyle(TableStyle([("BACKGROUND",(0,0),(0,-1),colors.HexColor("#EAF1F7")),("GRID",(0,0),(-1,-1),.4,colors.HexColor("#D5DEE8")),("VALIGN",(0,0),(-1,-1),"TOP"),("PADDING",(0,0),(-1,-1),8)])); story.append(table); story.append(Spacer(1,14))
        story.append(Paragraph("Detected indicators",styles["Heading2"]))
        for f in json.loads(row["findings"]): story.append(Paragraph(f"<b>{f['title']}</b> ({f['severity']}): {f['detail']}",styles["BodyText"])); story.append(Spacer(1,6))
        story.append(Paragraph("Recommended action",styles["Heading2"])); story.append(Paragraph(row["recommendation"],styles["BodyText"])); story.append(Spacer(1,12))
        story.append(Paragraph("Important: This is an assistive heuristic assessment, not a guarantee or formal security verdict. A low score does not mean an item is safe.",styles["Italic"]))
        doc.build(story); buff.seek(0)
        return StreamingResponse(buff,media_type="application/pdf",headers={"Content-Disposition":f"attachment; filename=scamsathi-scan-{scan_id}.pdf"})
    except ImportError: raise HTTPException(501,"PDF dependency missing. Install reportlab.")
