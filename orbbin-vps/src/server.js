require('dotenv').config();
const express = require('express');
const session = require('express-session');
const pgSession = require('connect-pg-simple')(session);
const bcrypt = require('bcryptjs');
const nodemailer = require('nodemailer');
const crypto = require('crypto');
const fs = require('fs/promises');
const path = require('path');
const multer = require('multer');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { z } = require('zod');
const { pool, query } = require('./db');

const app = express();
const upload = multer({storage:multer.memoryStorage(),limits:{fileSize:20*1024*1024,files:4},fileFilter:(req,file,cb)=>['image/jpeg','image/png','image/webp','video/mp4','video/webm'].includes(file.mimetype)?cb(null,true):cb(new Error('فقط تصویر JPEG/PNG/WebP و ویدئوی MP4/WebM مجاز است.'))});
const privateUploadDir=path.resolve(process.env.PRIVATE_UPLOAD_DIR||'/app/private-uploads');
function validUploadSignature(file){const b=file.buffer;if(!b||b.length<12)return false;switch(file.mimetype){case 'image/jpeg':return b[0]===0xff&&b[1]===0xd8&&b[2]===0xff;case 'image/png':return b.subarray(0,8).equals(Buffer.from([0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a]));case 'image/webp':return b.subarray(0,4).toString('ascii')==='RIFF'&&b.subarray(8,12).toString('ascii')==='WEBP';case 'video/mp4':return b.subarray(4,8).toString('ascii')==='ftyp';case 'video/webm':return b.subarray(0,4).equals(Buffer.from([0x1a,0x45,0xdf,0xa3]));default:return false;}}
const PORT = Number(process.env.PORT || 3000);
const baseUrl = (process.env.PUBLIC_BASE_URL || 'http://localhost:3000').replace(/\/$/, '');
if (process.env.NODE_ENV === 'production' && (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 48 || process.env.SESSION_SECRET.includes('CHANGE_ME'))) { throw new Error('SESSION_SECRET must be a unique random value of at least 48 characters in production.'); }
if (process.env.NODE_ENV === 'production' && (!process.env.PAYOUT_ENCRYPTION_KEY || process.env.PAYOUT_ENCRYPTION_KEY.length < 32 || process.env.PAYOUT_ENCRYPTION_KEY.includes('CHANGE_ME'))) { throw new Error('PAYOUT_ENCRYPTION_KEY must be a unique secret of at least 32 characters in production.'); }
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", 'https://cdn.jsdelivr.net'],
      styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
      fontSrc: ["'self'", 'data:', 'https://fonts.gstatic.com'],
      imgSrc: ["'self'", 'data:', 'https:'],
      connectSrc: ["'self'", 'https:'],
      mediaSrc: ["'self'", 'https:', 'blob:'],
      frameAncestors: ["'none'"]
    }
  }
}));
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: false, limit: '20kb' }));
app.use(session({
  store: new pgSession({ pool, tableName: 'user_sessions', createTableIfMissing: true }),
  name: 'orb.sid',
  secret: process.env.SESSION_SECRET || 'unsafe-development-secret-change-me',
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 1000 * 60 * 60 * 12 }
}));
app.use('/api', rateLimit({ windowMs: 15 * 60 * 1000, limit: 240, standardHeaders: 'draft-7', legacyHeaders: false }));
app.use('/api', (req,res,next)=>{
  if(['GET','HEAD','OPTIONS'].includes(req.method) || !req.get('origin')) return next();
  try { if(new URL(req.get('origin')).host!==req.get('host')) return res.status(403).json({error:'درخواست بین‌مبدأیی رد شد.'}); } catch { return res.status(403).json({error:'مبدأ درخواست نامعتبر است.'}); }
  next();
});
app.use(express.static('public', { extensions: ['html'] }));

const ranks = ['normal', 'gold', 'star', 'diamond', 'legendary'];
const scopes = ['support', 'moderator', 'rank_review', 'ban_review', 'finance', 'operations'];
const rankLabels = { normal: 'عادی', gold: 'طلایی', star: 'ستاره', diamond: 'الماس', legendary: 'افسانه‌ای' };
const rankShares = { normal: 5000, gold: 6000, star: 7000, diamond: 8000, legendary: null };

function asyncRoute(fn) { return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next); }
const requireAuth = asyncRoute(async (req, res, next) => {
  if (!req.session.userId) return res.status(401).json({ error: 'ابتدا وارد حساب شوید.' });
  const active = await query('SELECT is_active FROM users WHERE id=$1', [req.session.userId]);
  if (!active.rowCount || !active.rows[0].is_active) { req.session.destroy(()=>{}); return res.status(401).json({ error: 'این حساب غیرفعال شده است.' }); }
  next();
});
const requireOwner = asyncRoute(async (req, res, next) => {
  if (!req.session.userId) return res.status(401).json({ error: 'ابتدا وارد شوید.' });
  const r = await query('SELECT id,username,display_name,role,admin_scope,rank,is_active,totp_enabled FROM users WHERE id=$1', [req.session.userId]);
  if (!r.rowCount || !r.rows[0].is_active || r.rows[0].role !== 'owner') return res.status(403).json({ error: 'دسترسی مالک لازم است.' });
  if(process.env.NODE_ENV==='production'&&!r.rows[0].totp_enabled)return res.status(403).json({error:'برای دسترسی مالک، ابتدا MFA را از بخش امنیت حساب فعال کنید.'});
  req.user = r.rows[0]; next();
});
const requireAdmin = asyncRoute(async (req, res, next) => {
  if (!req.session.userId) return res.status(401).json({ error: 'ابتدا وارد شوید.' });
  const r = await query('SELECT id,username,display_name,role,admin_scope,rank,is_active,totp_enabled FROM users WHERE id=$1', [req.session.userId]);
  if (!r.rowCount || !r.rows[0].is_active || !['owner','admin'].includes(r.rows[0].role)) return res.status(403).json({ error: 'دسترسی مدیریتی لازم است.' });
  if(process.env.NODE_ENV==='production'&&!r.rows[0].totp_enabled)return res.status(403).json({error:'برای دسترسی مدیریتی، ابتدا MFA را از بخش امنیت حساب فعال کنید.'});
  req.user = r.rows[0]; next();
});
function audit(actor, action, target, details={}) {
  return query('INSERT INTO audit_logs(actor_id,action,target_user_id,details) VALUES($1,$2,$3,$4)', [actor, action, target || null, JSON.stringify(details)]);
}
function safeUser(u) {
  return { id: u.id, username: u.username, displayName: u.display_name, role: u.role, adminScope: u.admin_scope, rank: u.rank, followers: u.followers_count, orbBalance: u.orb_balance };
}
function randomKey() { return crypto.randomBytes(32).toString('hex'); }
function base32Encode(buffer){const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';let bits=0,value=0,out='';for(const byte of buffer){value=(value<<8)|byte;bits+=8;while(bits>=5){out+=alphabet[(value>>>(bits-5))&31];bits-=5;value&=(1<<bits)-1;}}if(bits)out+=alphabet[(value<<(5-bits))&31];return out;}
function base32Decode(input){const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';let bits=0,value=0;const out=[];for(const ch of input.toUpperCase().replace(/=+$/,'')){const n=alphabet.indexOf(ch);if(n<0)throw new Error('Invalid base32');value=(value<<5)|n;bits+=5;if(bits>=8){out.push((value>>>(bits-8))&255);bits-=8;value&=(1<<bits)-1;}}return Buffer.from(out);}
function totpCode(secret,at=Date.now()){const counter=Math.floor(at/30000);const msg=Buffer.alloc(8);msg.writeBigUInt64BE(BigInt(counter));const digest=crypto.createHmac('sha1',base32Decode(secret)).update(msg).digest();const offset=digest[digest.length-1]&15;const binary=((digest[offset]&127)<<24)|((digest[offset+1]&255)<<16)|((digest[offset+2]&255)<<8)|(digest[offset+3]&255);return String(binary%1000000).padStart(6,'0');}
function verifyTotp(secret,code){if(!secret||!/^\d{6}$/.test(String(code||'')))return false;const now=Date.now();for(const drift of [-1,0,1]){const expected=totpCode(secret,now+drift*30000);if(crypto.timingSafeEqual(Buffer.from(expected),Buffer.from(String(code))))return true;}return false;}
function payoutCipherKey(){return crypto.createHash('sha256').update(process.env.PAYOUT_ENCRYPTION_KEY||process.env.SESSION_SECRET||'unsafe-development-payout-key').digest();}
function encryptPayoutDetails(value){const iv=crypto.randomBytes(12);const cipher=crypto.createCipheriv('aes-256-gcm',payoutCipherKey(),iv);const encrypted=Buffer.concat([cipher.update(value,'utf8'),cipher.final()]);return `enc:v1:${iv.toString('hex')}:${cipher.getAuthTag().toString('hex')}:${encrypted.toString('hex')}`;}
function decryptPayoutDetails(value){if(!String(value).startsWith('enc:v1:'))return String(value);const parts=String(value).split(':');if(parts.length!==5)throw new Error('Encrypted payout details are malformed');const decipher=crypto.createDecipheriv('aes-256-gcm',payoutCipherKey(),Buffer.from(parts[2],'hex'));decipher.setAuthTag(Buffer.from(parts[3],'hex'));return Buffer.concat([decipher.update(Buffer.from(parts[4],'hex')),decipher.final()]).toString('utf8');}

app.get('/api/health', asyncRoute(async (req,res) => { await query('SELECT 1'); res.json({ ok:true, service:'orbbin', database:'ok', time:new Date().toISOString() }); }));
app.get('/api/me', asyncRoute(async (req,res) => {
  if (!req.session.userId) return res.json({ user:null });
  const r = await query('SELECT id,username,display_name,role,admin_scope,rank,followers_count,orb_balance,email,phone,email_verified,phone_verified,is_active,totp_enabled FROM users WHERE id=$1',[req.session.userId]);
  res.json({ user:r.rowCount && r.rows[0].is_active ? { ...safeUser(r.rows[0]), email:r.rows[0].email, phone:r.rows[0].phone, emailVerified:r.rows[0].email_verified, phoneVerified:r.rows[0].phone_verified, totpEnabled:r.rows[0].totp_enabled } : null });
}));

app.post('/api/auth/register', rateLimit({ windowMs: 60*60*1000, limit: 8 }), asyncRoute(async (req,res) => {
  const schema = z.object({
    username:z.string().min(3).max(30).regex(/^[a-zA-Z0-9_]+$/),
    displayName:z.string().min(2).max(80),
    email:z.string().email().max(254).optional().or(z.literal('')),
    phone:z.string().regex(/^\+?[0-9]{8,15}$/).optional().or(z.literal('')),
    password:z.string().min(12).max(128)
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({error:'اطلاعات نامعتبر است. رمز عبور باید حداقل ۱۲ نویسه باشد.'});
  const d=parsed.data, email=d.email || null, phone=d.phone || null;
  if (!email && !phone) return res.status(400).json({error:'ایمیل یا شماره موبایل الزامی است.'});
  if (d.username.toLowerCase() === (process.env.OWNER_USERNAME || 'owner').toLowerCase() || ['api','hls','live','gaming','music','game-talk','categories','account','creator','support','donate','rhniffhik','styles.css','app.js','channel.html','channel.js'].includes(d.username.toLowerCase())) return res.status(409).json({error:'این نام کاربری رزرو شده و قابل استفاده نیست.'});
  const hash=await bcrypt.hash(d.password,12);
  try {
    const r=await query(`INSERT INTO users(username,email,phone,password_hash,display_name)
      VALUES($1,$2,$3,$4,$5) RETURNING id,username,display_name,role,rank,followers_count,orb_balance`,
      [d.username.toLowerCase(),email && email.toLowerCase(),phone,hash,d.displayName]);
    req.session.regenerate(err=>{if(err)return res.status(500).json({error:'خطا در ایجاد نشست امن.'});req.session.userId=r.rows[0].id;req.session.save(err2=>{if(err2)return res.status(500).json({error:'خطا در ذخیره نشست امن.'});res.status(201).json({user:safeUser(r.rows[0]), notice:'حساب ساخته شد. برای خرید ORB، ایمیل یا موبایل را تأیید کنید.'});});});
  } catch(e) {
    if(e.code==='23505') return res.status(409).json({error:'نام کاربری، ایمیل یا موبایل قبلاً ثبت شده است.'});
    throw e;
  }
}));
app.post('/api/auth/login', rateLimit({windowMs:15*60*1000,limit:8}), asyncRoute(async(req,res)=>{
  const p=z.object({username:z.string().min(1).max(254),password:z.string().min(1).max(128),otp:z.string().optional()}).safeParse(req.body);
  if(!p.success) return res.status(400).json({error:'اطلاعات ورود نامعتبر است.'});
  const v=p.data.username.toLowerCase();
  const r=await query("SELECT * FROM users WHERE is_active=true AND (lower(username)= $1 OR lower(coalesce(email,''))=$1 OR phone=$1) LIMIT 1",[v]);
  const identity=crypto.createHash('sha256').update((r.rowCount && r.rows[0].role==='owner'?'owner:'+r.rows[0].id:'login:'+v)).digest('hex');
  const failure=await query('SELECT attempts,locked_until FROM login_failures WHERE identity_key=$1',[identity]);
  if(failure.rowCount && failure.rows[0].locked_until && new Date(failure.rows[0].locked_until)>new Date()) return res.status(429).json({error:'ورود موقتاً قفل شده است. بعداً دوباره تلاش کنید.'});
  if(!r.rowCount || !(await bcrypt.compare(p.data.password,r.rows[0].password_hash))) {
    if(r.rowCount && r.rows[0].role==='owner') {
      await query(`INSERT INTO login_failures(identity_key,attempts,first_failed_at,locked_until) VALUES($1,1,NOW(),NULL)
        ON CONFLICT(identity_key) DO UPDATE SET attempts=CASE WHEN login_failures.first_failed_at < NOW()-INTERVAL '15 minutes' THEN 1 ELSE login_failures.attempts+1 END,
        first_failed_at=CASE WHEN login_failures.first_failed_at < NOW()-INTERVAL '15 minutes' THEN NOW() ELSE login_failures.first_failed_at END,
        locked_until=CASE WHEN (CASE WHEN login_failures.first_failed_at < NOW()-INTERVAL '15 minutes' THEN 1 ELSE login_failures.attempts+1 END)>=3 THEN NOW()+INTERVAL '30 minutes' ELSE NULL END`,[identity]);
    }
    return res.status(401).json({error:'نام کاربری یا رمز عبور اشتباه است.'});
  }
  if(['owner','admin'].includes(r.rows[0].role)&&r.rows[0].totp_enabled){
    let valid=false;try{valid=verifyTotp(decryptPayoutDetails(r.rows[0].totp_secret),p.data.otp||'')}catch{}
    if(!valid){if(r.rows[0].role==='owner')await query(`INSERT INTO login_failures(identity_key,attempts,first_failed_at,locked_until) VALUES($1,1,NOW(),NULL) ON CONFLICT(identity_key) DO UPDATE SET attempts=CASE WHEN login_failures.first_failed_at < NOW()-INTERVAL '15 minutes' THEN 1 ELSE login_failures.attempts+1 END,first_failed_at=CASE WHEN login_failures.first_failed_at < NOW()-INTERVAL '15 minutes' THEN NOW() ELSE login_failures.first_failed_at END,locked_until=CASE WHEN (CASE WHEN login_failures.first_failed_at < NOW()-INTERVAL '15 minutes' THEN 1 ELSE login_failures.attempts+1 END)>=3 THEN NOW()+INTERVAL '30 minutes' ELSE NULL END`,[identity]);return res.status(401).json({error:'کد MFA نامعتبر است.'});}
  }
  if(r.rows[0].role==='owner') await query('DELETE FROM login_failures WHERE identity_key=$1',[identity]);
  req.session.regenerate(err=>{
    if(err) return res.status(500).json({error:'خطا در ایجاد نشست.'});
    req.session.userId=r.rows[0].id;
    req.session.save(err2=>{
      if(err2) return res.status(500).json({error:'خطا در ذخیره نشست.'});
      res.json({user:safeUser(r.rows[0])});
    });
  });
}));
app.post('/api/auth/login/otp/send',rateLimit({windowMs:60*60*1000,limit:5}),asyncRoute(async(req,res)=>{
  const p=z.object({phone:z.string().regex(/^\+?[0-9]{8,15}$/)}).safeParse(req.body);if(!p.success)return res.status(400).json({error:'شماره موبایل نامعتبر است.'});if(!process.env.KAVENEGAR_API_KEY)return res.status(503).json({error:'ورود پیامکی هنوز پیکربندی نشده است.'});
  const user=await query("SELECT id,phone FROM users WHERE phone=$1 AND phone_verified=true AND is_active=true",[p.data.phone]);if(!user.rowCount)return res.json({sent:true,notice:'اگر شمارهٔ تأییدشده‌ای برای این حساب وجود داشته باشد، کد ارسال می‌شود.'});
  const destination=`login:${p.data.phone}`,code=String(crypto.randomInt(100000,1000000)),secret=process.env.OTP_SECRET||process.env.SESSION_SECRET||'development-only-otp-secret';const hash=crypto.createHmac('sha256',secret).update(`${user.rows[0].id}:${destination}:${code}`).digest('hex');await query('UPDATE otp_codes SET consumed_at=NOW() WHERE user_id=$1 AND destination=$2 AND consumed_at IS NULL',[user.rows[0].id,destination]);await query('INSERT INTO otp_codes(user_id,destination,code_hash,expires_at) VALUES($1,$2,$3,NOW()+INTERVAL \'10 minutes\')',[user.rows[0].id,destination,hash]);
  const body=new URLSearchParams({receptor:p.data.phone,message:`کد ورود ORB BIN: ${code} (اعتبار ۱۰ دقیقه)`});if(process.env.KAVENEGAR_SENDER)body.set('sender',process.env.KAVENEGAR_SENDER);const sms=await fetch(`https://api.kavenegar.com/v1/${encodeURIComponent(process.env.KAVENEGAR_API_KEY)}/sms/send.json`,{method:'POST',headers:{'content-type':'application/x-www-form-urlencoded'},body,signal:AbortSignal.timeout(10000)});const sd=await sms.json();if(!sms.ok||!Number.isFinite(Number(sd?.return?.status))||Number(sd?.return?.status)<200||Number(sd?.return?.status)>=300)return res.status(502).json({error:'ارسال کد ورود ناموفق بود.'});res.json({sent:true,expiresInSeconds:600});
}));
app.post('/api/auth/login/otp/verify',rateLimit({windowMs:15*60*1000,limit:10}),asyncRoute(async(req,res)=>{
  const p=z.object({phone:z.string().regex(/^\+?[0-9]{8,15}$/),code:z.string().regex(/^\d{6}$/),mfaCode:z.string().optional()}).safeParse(req.body);if(!p.success)return res.status(400).json({error:'شماره یا کد نامعتبر است.'});const u=await query("SELECT * FROM users WHERE phone=$1 AND phone_verified=true AND is_active=true",[p.data.phone]);if(!u.rowCount)return res.status(401).json({error:'شماره یا کد نامعتبر است.'});const destination=`login:${p.data.phone}`;const q=await query('SELECT id,code_hash,expires_at,attempts FROM otp_codes WHERE user_id=$1 AND destination=$2 AND consumed_at IS NULL ORDER BY id DESC LIMIT 1',[u.rows[0].id,destination]);if(!q.rowCount||new Date(q.rows[0].expires_at)<new Date()||Number(q.rows[0].attempts)>=5)return res.status(401).json({error:'کد ورود منقضی شده یا معتبر نیست.'});const secret=process.env.OTP_SECRET||process.env.SESSION_SECRET||'development-only-otp-secret';const hash=crypto.createHmac('sha256',secret).update(`${u.rows[0].id}:${destination}:${p.data.code}`).digest('hex');if(!crypto.timingSafeEqual(Buffer.from(hash),Buffer.from(q.rows[0].code_hash))){await query('UPDATE otp_codes SET attempts=attempts+1 WHERE id=$1',[q.rows[0].id]);return res.status(401).json({error:'شماره یا کد نامعتبر است.'});}
  if(['owner','admin'].includes(u.rows[0].role)&&u.rows[0].totp_enabled){let valid=false;try{valid=verifyTotp(decryptPayoutDetails(u.rows[0].totp_secret),p.data.mfaCode||'')}catch{}if(!valid)return res.status(401).json({error:'برای این حساب، کد MFA نیز لازم است.'});}
  await query('UPDATE otp_codes SET consumed_at=NOW() WHERE id=$1',[q.rows[0].id]);req.session.regenerate(err=>{if(err)return res.status(500).json({error:'خطا در ایجاد نشست امن.'});req.session.userId=u.rows[0].id;req.session.save(err2=>{if(err2)return res.status(500).json({error:'خطا در ذخیره نشست امن.'});res.json({user:safeUser(u.rows[0])});});});
}));
app.post('/api/security/mfa/setup',requireAuth,asyncRoute(async(req,res)=>{
  const p=z.object({password:z.string().min(1).max(128)}).safeParse(req.body);if(!p.success)return res.status(400).json({error:'رمز عبور فعلی الزامی است.'});
  const u=await query("SELECT id,username,role,password_hash,totp_enabled FROM users WHERE id=$1",[req.session.userId]);if(!u.rowCount||!['owner','admin'].includes(u.rows[0].role))return res.status(403).json({error:'MFA ویژه حساب مالک و مدیران است.'});if(!(await bcrypt.compare(p.data.password,u.rows[0].password_hash)))return res.status(401).json({error:'رمز عبور فعلی نادرست است.'});if(u.rows[0].totp_enabled)return res.status(409).json({error:'MFA قبلاً فعال شده است. برای تعویض با پشتیبانی تماس بگیرید.'});
  const secret=base32Encode(crypto.randomBytes(20));await query('UPDATE users SET totp_secret=$2 WHERE id=$1',[req.session.userId,encryptPayoutDetails(secret)]);const label=encodeURIComponent(`ORB BIN:${u.rows[0].username}`);res.json({secret,otpauth:`otpauth://totp/${label}?secret=${secret}&issuer=ORB%20BIN&algorithm=SHA1&digits=6&period=30`,notice:'این secret را در اپلیکیشن Authenticator وارد کنید و قبل از خروج، فعال‌سازی را با کد تأیید کنید.'});
}));
app.post('/api/security/mfa/enable',requireAuth,asyncRoute(async(req,res)=>{
  const p=z.object({password:z.string().min(1).max(128),code:z.string().regex(/^\d{6}$/)}).safeParse(req.body);if(!p.success)return res.status(400).json({error:'رمز فعلی و کد ۶ رقمی الزامی است.'});const u=await query("SELECT id,role,password_hash,totp_secret,totp_enabled FROM users WHERE id=$1",[req.session.userId]);if(!u.rowCount||!['owner','admin'].includes(u.rows[0].role))return res.status(403).json({error:'MFA ویژه حساب مالک و مدیران است.'});if(!(await bcrypt.compare(p.data.password,u.rows[0].password_hash)))return res.status(401).json({error:'رمز عبور فعلی نادرست است.'});if(u.rows[0].totp_enabled)return res.status(409).json({error:'MFA قبلاً فعال شده است.'});let secret;try{secret=decryptPayoutDetails(u.rows[0].totp_secret||'')}catch{}if(!secret||!verifyTotp(secret,p.data.code))return res.status(400).json({error:'کد Authenticator معتبر نیست.'});await query('UPDATE users SET totp_enabled=true WHERE id=$1',[req.session.userId]);await audit(req.session.userId,'mfa_enabled',req.session.userId,{});res.json({enabled:true});
}));
app.put('/api/account/profile',requireAuth,asyncRoute(async(req,res)=>{
  const p=z.object({displayName:z.string().trim().min(2).max(80),email:z.string().email().max(254).optional().or(z.literal('')),phone:z.string().regex(/^\+?[0-9]{8,15}$/).optional().or(z.literal(''))}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'نام نمایشی یا اطلاعات تماس نامعتبر است.'});const email=p.data.email||null,phone=p.data.phone||null;if(!email&&!phone)return res.status(400).json({error:'حداقل ایمیل یا شماره موبایل باید ثبت باشد.'});
  try{const q=await query(`UPDATE users SET display_name=$2,email=$3,phone=$4,email_verified=CASE WHEN coalesce(email,'')<>coalesce($3,'') THEN false ELSE email_verified END,phone_verified=CASE WHEN coalesce(phone,'')<>coalesce($4,'') THEN false ELSE phone_verified END WHERE id=$1 RETURNING id,username,display_name,role,admin_scope,rank,followers_count,orb_balance,email,phone,email_verified,phone_verified,totp_enabled`,[req.session.userId,p.data.displayName,email&&email.toLowerCase(),phone]);res.json({user:{...safeUser(q.rows[0]),email:q.rows[0].email,phone:q.rows[0].phone,emailVerified:q.rows[0].email_verified,phoneVerified:q.rows[0].phone_verified,totpEnabled:q.rows[0].totp_enabled}})}catch(e){if(e.code==='23505')return res.status(409).json({error:'این ایمیل یا شماره موبایل قبلاً ثبت شده است.'});throw e;}
}));
app.post('/api/auth/verification/send',requireAuth,rateLimit({windowMs:60*60*1000,limit:5}),asyncRoute(async(req,res)=>{
  const p=z.object({channel:z.enum(['email','phone'])}).safeParse(req.body);if(!p.success)return res.status(400).json({error:'روش تأیید نامعتبر است.'});
  const u=await query('SELECT email,phone,email_verified,phone_verified,is_active,totp_enabled FROM users WHERE id=$1',[req.session.userId]);
  const user=u.rows[0],destination=p.data.channel==='email'?user.email:user.phone,verified=p.data.channel==='email'?user.email_verified:user.phone_verified;
  if(!destination)return res.status(400).json({error:'برای این روش، اطلاعات تماس در حساب ثبت نشده است.'});
  if(verified)return res.status(409).json({error:'این روش تماس قبلاً تأیید شده است.'});
  const code=String(crypto.randomInt(100000,1000000));
  const secret=process.env.OTP_SECRET||process.env.SESSION_SECRET||'development-only-otp-secret';
  const codeHash=crypto.createHmac('sha256',secret).update(`${req.session.userId}:${destination}:${code}`).digest('hex');
  await query('UPDATE otp_codes SET consumed_at=NOW() WHERE user_id=$1 AND destination=$2 AND consumed_at IS NULL',[req.session.userId,destination]);
  await query('INSERT INTO otp_codes(user_id,destination,code_hash,expires_at) VALUES($1,$2,$3,NOW()+INTERVAL \'10 minutes\')',[req.session.userId,destination,codeHash]);
  try {
    if(p.data.channel==='email') {
      if(!process.env.SMTP_HOST||!process.env.SMTP_USER||!process.env.SMTP_PASSWORD) return res.status(503).json({error:'ارسال ایمیل هنوز پیکربندی نشده است؛ SMTP را در .env تنظیم کنید.'});
      const transporter=nodemailer.createTransport({host:process.env.SMTP_HOST,port:Number(process.env.SMTP_PORT||587),secure:Number(process.env.SMTP_PORT||587)===465,auth:{user:process.env.SMTP_USER,pass:process.env.SMTP_PASSWORD}});
      await transporter.sendMail({from:process.env.SMTP_FROM||process.env.SMTP_USER,to:destination,subject:'کد تأیید ORB BIN',text:`کد تأیید شما: ${code}\nاین کد تا ۱۰ دقیقه معتبر است. اگر شما درخواست نداده‌اید، این پیام را نادیده بگیرید.`});
    } else {
      if(!process.env.KAVENEGAR_API_KEY) return res.status(503).json({error:'ارسال پیامک هنوز پیکربندی نشده است؛ کلید کاوه‌نگار را در .env تنظیم کنید.'});
      const body=new URLSearchParams({receptor:destination,message:`کد تأیید ORB BIN: ${code} (اعتبار ۱۰ دقیقه)`});if(process.env.KAVENEGAR_SENDER)body.set('sender',process.env.KAVENEGAR_SENDER);
      const sms=await fetch(`https://api.kavenegar.com/v1/${encodeURIComponent(process.env.KAVENEGAR_API_KEY)}/sms/send.json`,{method:'POST',headers:{'content-type':'application/x-www-form-urlencoded'},body,signal:AbortSignal.timeout(10000)});
      const sd=await sms.json();if(!sms.ok||!Number.isFinite(Number(sd?.return?.status))||Number(sd?.return?.status)<200||Number(sd?.return?.status)>=300)return res.status(502).json({error:'ارسال پیامک توسط سرویس‌دهنده تأیید نشد.'});
    }
  } catch(e) { console.error('Verification delivery failed:',e.message);return res.status(502).json({error:'ارسال کد تأیید ناموفق بود؛ تنظیمات سرویس‌دهنده را بررسی کنید.'}); }
  res.json({sent:true,expiresInSeconds:600});
}));
app.post('/api/auth/verification/verify',requireAuth,rateLimit({windowMs:15*60*1000,limit:10}),asyncRoute(async(req,res)=>{
  const p=z.object({channel:z.enum(['email','phone']),code:z.string().regex(/^[0-9]{6}$/)}).safeParse(req.body);if(!p.success)return res.status(400).json({error:'کد تأیید باید ۶ رقم باشد.'});
  const u=await query('SELECT email,phone FROM users WHERE id=$1',[req.session.userId]);const destination=p.data.channel==='email'?u.rows[0].email:u.rows[0].phone;
  if(!destination)return res.status(400).json({error:'اطلاعات تماس ثبت نشده است.'});
  const q=await query('SELECT id,code_hash,expires_at,attempts FROM otp_codes WHERE user_id=$1 AND destination=$2 AND consumed_at IS NULL ORDER BY id DESC LIMIT 1',[req.session.userId,destination]);
  if(!q.rowCount||new Date(q.rows[0].expires_at)<new Date()||Number(q.rows[0].attempts)>=5)return res.status(400).json({error:'کد منقضی شده یا معتبر نیست؛ کد تازه درخواست کن.'});
  const secret=process.env.OTP_SECRET||process.env.SESSION_SECRET||'development-only-otp-secret';const hash=crypto.createHmac('sha256',secret).update(`${req.session.userId}:${destination}:${p.data.code}`).digest('hex');
  if(!crypto.timingSafeEqual(Buffer.from(hash),Buffer.from(q.rows[0].code_hash))){await query('UPDATE otp_codes SET attempts=attempts+1 WHERE id=$1',[q.rows[0].id]);return res.status(400).json({error:'کد تأیید اشتباه است.'});}
  await query('UPDATE otp_codes SET consumed_at=NOW() WHERE id=$1',[q.rows[0].id]);await query(`UPDATE users SET ${p.data.channel==='email'?'email_verified':'phone_verified'}=true WHERE id=$1`,[req.session.userId]);
  res.json({verified:true,channel:p.data.channel});
}));
app.post('/api/auth/logout',(req,res)=>req.session.destroy(()=>{res.clearCookie('orb.sid');res.json({ok:true});}));

app.get('/api/categories',(req,res)=>res.json({categories:[
  {slug:'gaming',name:'اورب گیم',children:[{slug:'minecraft',name:'ماینکرفت'},{slug:'call-of-duty',name:'کالاف دیوتی'},{slug:'game-talk',name:'گیم تالک'},{slug:'other-games',name:'سایر بازی‌ها'}]},
  {slug:'music',name:'اورب موزیک',children:[]},{slug:'creative',name:'سرگرمی و خلاقیت',children:[]}
]}));
app.get('/api/streams',asyncRoute(async(req,res)=>{
  const r=await query(`SELECT u.username,u.display_name,u.rank,u.followers_count,
    ss.title,ss.category_slug,ss.is_live
    FROM users u LEFT JOIN stream_settings ss ON ss.user_id=u.id
    WHERE u.role='user' ORDER BY ss.is_live DESC NULLS LAST,u.created_at DESC LIMIT 24`);
  res.json({streams:r.rows.map(u=>({username:u.username,title:u.title||'کانال '+u.display_name,displayName:u.display_name,rank:u.rank,rankLabel:rankLabels[u.rank],followers:Number(u.followers_count),live:!!u.is_live,category:u.category_slug||'gaming',playbackUrl:u.is_live?`/hls/${encodeURIComponent(u.username)}.m3u8`:null}))});
}));
app.get('/api/creator/stream-settings',requireAuth,asyncRoute(async(req,res)=>{
  const q=await query(`SELECT title,category_slug,is_live FROM stream_settings WHERE user_id=$1`,[req.session.userId]);
  res.json({settings:q.rows[0]||{title:'',category_slug:'gaming',is_live:false}});
}));
app.put('/api/creator/stream-settings',requireAuth,asyncRoute(async(req,res)=>{
  const p=z.object({title:z.string().max(160).default(''),categorySlug:z.enum(['gaming','minecraft','call-of-duty','game-talk','other-games','music','creative']).default('gaming')}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'عنوان یا دسته نامعتبر است.'});
  const q=await query(`INSERT INTO stream_settings(user_id,title,category_slug) VALUES($1,$2,$3)
    ON CONFLICT(user_id) DO UPDATE SET title=EXCLUDED.title,category_slug=EXCLUDED.category_slug,updated_at=NOW()
    RETURNING title,category_slug,is_live`,[req.session.userId,p.data.title,p.data.categorySlug]);
  res.json({settings:q.rows[0]});
}));
app.post('/api/creator/stream-key',requireAuth,rateLimit({windowMs:60*60*1000,limit:5}),asyncRoute(async(req,res)=>{
  const key=randomKey();
  await query('UPDATE users SET stream_key_hash=$2 WHERE id=$1',[req.session.userId,crypto.createHash('sha256').update(key).digest('hex')]);
  res.json({streamKey:`${(await query('SELECT username FROM users WHERE id=$1',[req.session.userId])).rows[0].username}?key=${key}`,server:`rtmp://${process.env.RTMP_PUBLIC_HOST||'localhost'}/live`,warning:'این کلید فقط همین بار نمایش داده می‌شود؛ آن را محرمانه نگه دارید.'});
}));
app.post('/api/internal/rtmp/publish',asyncRoute(async(req,res)=>{
  const username=String(req.body.name||'');
  const args=String(req.body.args||'');
  const key=new URLSearchParams(args.replace(/^\?/,'')).get('key')||'';
  if(!/^[a-zA-Z0-9_]{3,30}$/.test(username) || !key || key.length>128)return res.status(403).send('denied');
  const hash=crypto.createHash('sha256').update(key).digest('hex');
  const u=await query('SELECT id,username FROM users WHERE username=$1 AND stream_key_hash=$2',[username.toLowerCase(),hash]);
  if(!u.rowCount)return res.status(403).send('denied');
  await query(`INSERT INTO stream_settings(user_id,is_live) VALUES($1,true)
    ON CONFLICT(user_id) DO UPDATE SET is_live=true,updated_at=NOW()`,[u.rows[0].id]);
  res.status(200).send('ok');
}));
app.post('/api/internal/rtmp/publish-done',asyncRoute(async(req,res)=>{
  const username=String(req.body.name||'');
  const args=String(req.body.args||'');
  const key=new URLSearchParams(args.replace(/^\?/,'')).get('key')||'';
  const hash=crypto.createHash('sha256').update(key).digest('hex');
  const u=await query('SELECT id FROM users WHERE username=$1 AND stream_key_hash=$2',[username.toLowerCase(),hash]);
  if(u.rowCount)await query('UPDATE stream_settings SET is_live=false,updated_at=NOW() WHERE user_id=$1',[u.rows[0].id]);
  res.status(200).send('ok');
}));
app.get('/api/channels/:username',asyncRoute(async(req,res)=>{
  const r=await query(`SELECT u.id,u.username,u.display_name,u.rank,u.followers_count,u.created_at,ss.title,ss.category_slug,ss.is_live FROM users u LEFT JOIN stream_settings ss ON ss.user_id=u.id WHERE u.username=$1`,[req.params.username.toLowerCase()]);
  if(!r.rowCount)return res.status(404).json({error:'کانال پیدا نشد.'});
  const u=r.rows[0];
  let following=false,canModerate=false,isOwner=false;
  if(req.session.userId) { const f=await query('SELECT 1 FROM follows WHERE follower_id=$1 AND followed_id=$2',[req.session.userId,u.id]); following=!!f.rowCount;isOwner=String(req.session.userId)===String(u.id);const actor=await query('SELECT role,admin_scope FROM users WHERE id=$1 AND is_active=true',[req.session.userId]);const mod=await query('SELECT 1 FROM channel_moderators WHERE channel_owner_id=$1 AND moderator_id=$2',[u.id,req.session.userId]);canModerate=isOwner||!!mod.rowCount||(actor.rowCount&&(actor.rows[0].role==='owner'||(actor.rows[0].role==='admin'&&actor.rows[0].admin_scope==='moderator'))); }
  res.json({channel:{username:u.username,displayName:u.display_name,rank:u.rank,rankLabel:rankLabels[u.rank],followers:Number(u.followers_count),createdAt:u.created_at,following,isOwner,canModerate,title:u.title||'',categorySlug:u.category_slug||'gaming',live:!!u.is_live,playbackUrl:u.is_live?`/hls/${encodeURIComponent(u.username)}.m3u8`:null}});
}));
app.post('/api/channels/:username/follow',requireAuth,asyncRoute(async(req,res)=>{
  const target=await query('SELECT id FROM users WHERE username=$1',[req.params.username.toLowerCase()]);
  if(!target.rowCount)return res.status(404).json({error:'کانال پیدا نشد.'});
  if(String(target.rows[0].id)===String(req.session.userId))return res.status(400).json({error:'نمی‌توانید کانال خودتان را دنبال کنید.'});
  const f=await query('SELECT 1 FROM follows WHERE follower_id=$1 AND followed_id=$2',[req.session.userId,target.rows[0].id]);
  if(f.rowCount) {
    const removed=await query('DELETE FROM follows WHERE follower_id=$1 AND followed_id=$2 RETURNING followed_id',[req.session.userId,target.rows[0].id]);
    if(removed.rowCount) await query('UPDATE users SET followers_count=GREATEST(0,followers_count-1) WHERE id=$1',[target.rows[0].id]);
    return res.json({following:false});
  }
  const added=await query('INSERT INTO follows(follower_id,followed_id) VALUES($1,$2) ON CONFLICT DO NOTHING RETURNING followed_id',[req.session.userId,target.rows[0].id]);
  if(added.rowCount) await query('UPDATE users SET followers_count=followers_count+1 WHERE id=$1',[target.rows[0].id]);
  res.json({following:true});
}));

app.get('/api/wallet',requireAuth,asyncRoute(async(req,res)=>{
  const [u,l,p,w]=await Promise.all([
    query('SELECT orb_balance,rank FROM users WHERE id=$1',[req.session.userId]),
    query('SELECT entry_type,orb_delta,amount_rial,reference,note,created_at FROM ledger WHERE user_id=$1 ORDER BY id DESC LIMIT 100',[req.session.userId]),
    query('SELECT id,amount_rial,orb_amount,status,ref_id,created_at FROM payments WHERE user_id=$1 ORDER BY id DESC LIMIT 50',[req.session.userId]),
    query('SELECT id,amount_rial,status,created_at FROM withdrawals WHERE user_id=$1 ORDER BY id DESC LIMIT 50',[req.session.userId])
  ]);
  res.json({balance:Number(u.rows[0].orb_balance),rank:u.rows[0].rank,ledger:l.rows,payments:p.rows,withdrawals:w.rows});
}));

app.post('/api/payments/zarinpal/request',requireAuth,rateLimit({windowMs:60*60*1000,limit:10}),asyncRoute(async(req,res)=>{
  const verified=await query('SELECT email_verified,phone_verified FROM users WHERE id=$1',[req.session.userId]);
  if(!verified.rowCount||(!verified.rows[0].email_verified&&!verified.rows[0].phone_verified))return res.status(403).json({error:'برای خرید ORB ابتدا ایمیل یا شماره موبایل خود را تأیید کنید.'});
  const p=z.object({orbAmount:z.number().int().min(Number(process.env.MIN_ORB_PURCHASE||11)).max(1000000)}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:`حداقل خرید ${process.env.MIN_ORB_PURCHASE||11} ORB است.`});
  if(!process.env.ZARINPAL_MERCHANT_ID)return res.status(503).json({error:'درگاه هنوز پیکربندی نشده است.'});
  const amount=BigInt(p.data.orbAmount)*BigInt(process.env.ORB_PRICE_RIAL||100000);
  if(amount>BigInt(Number.MAX_SAFE_INTEGER))return res.status(400).json({error:'مبلغ بیش از حد مجاز است.'});
  const endpoint=process.env.ZARINPAL_SANDBOX==='false'?'https://payment.zarinpal.com/pg/v4/payment/request.json':'https://sandbox.zarinpal.com/pg/v4/payment/request.json';
  const pr=await fetch(endpoint,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({
    merchant_id:process.env.ZARINPAL_MERCHANT_ID,amount:Number(amount),currency:'IRR',
    description:`خرید ${p.data.orbAmount} ORB در ORB BIN`,
    callback_url:`${baseUrl}/api/payments/zarinpal/callback`,
    metadata:{user_id:String(req.session.userId)}
  })});
  const data=await pr.json();
  const authority=data?.data?.authority;
  if(!authority)return res.status(502).json({error:'درگاه درخواست پرداخت را نپذیرفت.',details:data?.errors||data?.data||null});
  await query("INSERT INTO payments(user_id,amount_rial,orb_amount,authority,status) VALUES($1,$2,$3,$4,'pending')",[req.session.userId,Number(amount),p.data.orbAmount,authority]);
  res.json({url:`${process.env.ZARINPAL_SANDBOX==='false'?'https://www.zarinpal.com':'https://sandbox.zarinpal.com'}/pg/StartPay/${authority}`});
}));
app.post('/api/payments/zarinpal/donation-request',requireAuth,rateLimit({windowMs:60*60*1000,limit:5}),asyncRoute(async(req,res)=>{
  const verified=await query('SELECT email_verified,phone_verified FROM users WHERE id=$1',[req.session.userId]);if(!verified.rowCount||(!verified.rows[0].email_verified&&!verified.rows[0].phone_verified))return res.status(403).json({error:'برای پرداخت، ابتدا ایمیل یا شماره موبایل خود را تأیید کنید.'});
  const p=z.object({amountToman:z.number().int().min(1000).max(100000000)}).safeParse(req.body);if(!p.success)return res.status(400).json({error:'مبلغ حمایت باید بین ۱٬۰۰۰ تا ۱۰۰٬۰۰۰٬۰۰۰ تومان باشد.'});
  if(!process.env.ZARINPAL_MERCHANT_ID)return res.status(503).json({error:'درگاه هنوز پیکربندی نشده است.'});const amountRial=p.data.amountToman*10;
  const endpoint=process.env.ZARINPAL_SANDBOX==='false'?'https://payment.zarinpal.com/pg/v4/payment/request.json':'https://sandbox.zarinpal.com/pg/v4/payment/request.json';
  const pr=await fetch(endpoint,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({merchant_id:process.env.ZARINPAL_MERCHANT_ID,amount:amountRial,currency:'IRR',description:'حمایت مالی از پلتفرم ORB BIN',callback_url:`${baseUrl}/api/payments/zarinpal/callback`,metadata:{user_id:String(req.session.userId),type:'platform_donation'}})});const data=await pr.json();const authority=data?.data?.authority;if(!authority)return res.status(502).json({error:'درگاه درخواست حمایت را نپذیرفت.'});
  await query("INSERT INTO donations(user_id,amount_rial,authority,status) VALUES($1,$2,$3,'pending')",[req.session.userId,amountRial,authority]);res.json({url:`${process.env.ZARINPAL_SANDBOX==='false'?'https://www.zarinpal.com':'https://sandbox.zarinpal.com'}/pg/StartPay/${authority}`});
}));
app.get('/api/payments/zarinpal/callback',asyncRoute(async(req,res)=>{
  const authority=String(req.query.Authority||'');
  const status=String(req.query.Status||'');
  const p=await query('SELECT * FROM payments WHERE authority=$1',[authority]);
  if(!p.rowCount){
    const donationQuery=await query('SELECT * FROM donations WHERE authority=$1',[authority]);if(!donationQuery.rowCount)return res.redirect('/?payment=notfound');const donation=donationQuery.rows[0];
    if(donation.status==='paid')return res.redirect('/?donation=success');if(status!=='OK'){await query("UPDATE donations SET status='failed' WHERE id=$1 AND status='pending'",[donation.id]);return res.redirect('/?donation=failed');}
    const endpoint=process.env.ZARINPAL_SANDBOX==='false'?'https://payment.zarinpal.com/pg/v4/payment/verify.json':'https://sandbox.zarinpal.com/pg/v4/payment/verify.json';const vr=await fetch(endpoint,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({merchant_id:process.env.ZARINPAL_MERCHANT_ID,amount:Number(donation.amount_rial),authority})});const vd=await vr.json();if(vd?.data?.code!==100&&vd?.data?.code!==101){await query("UPDATE donations SET status='failed' WHERE id=$1 AND status='pending'",[donation.id]);return res.redirect('/?donation=failed');}
    const c=await pool.connect();try{await c.query('BEGIN');const locked=await c.query('SELECT * FROM donations WHERE id=$1 FOR UPDATE',[donation.id]);if(locked.rows[0].status!=='paid')await c.query("UPDATE donations SET status='paid',ref_id=$2,verified_at=NOW() WHERE id=$1",[donation.id,String(vd.data.ref_id||'')]);await c.query('COMMIT');}catch(e){await c.query('ROLLBACK');throw e;}finally{c.release();}return res.redirect('/?donation=success');
  }
  const payment=p.rows[0];
  if(payment.status==='paid')return res.redirect('/?payment=success');
  if(status!=='OK') {
    await query("UPDATE payments SET status='failed' WHERE id=$1 AND status='pending'",[payment.id]);
    return res.redirect('/?payment=failed');
  }
  const endpoint=process.env.ZARINPAL_SANDBOX==='false'?'https://payment.zarinpal.com/pg/v4/payment/verify.json':'https://sandbox.zarinpal.com/pg/v4/payment/verify.json';
  const vr=await fetch(endpoint,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({merchant_id:process.env.ZARINPAL_MERCHANT_ID,amount:Number(payment.amount_rial),authority})});
  const vd=await vr.json();
  const code=vd?.data?.code;
  if(code!==100 && code!==101) {
    await query("UPDATE payments SET status='failed' WHERE id=$1 AND status='pending'",[payment.id]);
    return res.redirect('/?payment=failed');
  }
  const client=await pool.connect();
  try {
    await client.query('BEGIN');
    const locked=await client.query('SELECT * FROM payments WHERE id=$1 FOR UPDATE',[payment.id]);
    if(locked.rows[0].status!=='paid') {
      await client.query("UPDATE payments SET status='paid',ref_id=$2,verified_at=NOW() WHERE id=$1",[payment.id,String(vd.data.ref_id||'')]);
      await client.query('UPDATE users SET orb_balance=orb_balance+$2 WHERE id=$1',[payment.user_id,payment.orb_amount]);
      await client.query("INSERT INTO ledger(user_id,entry_type,orb_delta,amount_rial,reference,note) VALUES($1,'purchase',$2,$3,$4,'خرید تأییدشده زرین‌پال')",[payment.user_id,payment.orb_amount,payment.amount_rial,authority]);
    }
    await client.query('COMMIT');
  } catch(e) { await client.query('ROLLBACK'); throw e; } finally { client.release(); }
  res.redirect('/?payment=success');
}));

app.get('/api/creator/earnings',requireAuth,asyncRoute(async(req,res)=>{
  const [u,ledgerRows,withdrawals]=await Promise.all([
    query('SELECT earnings_balance_rial,rank FROM users WHERE id=$1',[req.session.userId]),
    query("SELECT entry_type,amount_rial,reference,note,created_at FROM ledger WHERE user_id=$1 AND entry_type IN ('earning','withdrawal_reserve','withdrawal_refund') ORDER BY id DESC LIMIT 100",[req.session.userId]),
    query('SELECT id,amount_rial,status,created_at FROM withdrawals WHERE user_id=$1 ORDER BY id DESC LIMIT 50',[req.session.userId])
  ]);
  res.json({availableRial:Number(u.rows[0].earnings_balance_rial),rank:u.rows[0].rank,ledger:ledgerRows.rows,withdrawals:withdrawals.rows});
}));
app.post('/api/withdrawals',requireAuth,asyncRoute(async(req,res)=>{
  const p=z.object({amountRial:z.number().int().positive().max(1000000000),payoutDetails:z.string().min(8).max(1000)}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'مبلغ یا اطلاعات تسویه نامعتبر است.'});
  const c=await pool.connect();
  try {
    await c.query('BEGIN');
    const u=await c.query('SELECT earnings_balance_rial FROM users WHERE id=$1 FOR UPDATE',[req.session.userId]);
    if(!u.rowCount){await c.query('ROLLBACK');return res.status(401).json({error:'حساب پیدا نشد.'});}
    if(BigInt(u.rows[0].earnings_balance_rial)<BigInt(p.data.amountRial)){
      await c.query('ROLLBACK');
      return res.status(409).json({error:'موجودی درآمد قابل برداشت کافی نیست.',availableRial:Number(u.rows[0].earnings_balance_rial)});
    }
    await c.query('UPDATE users SET earnings_balance_rial=earnings_balance_rial-$2 WHERE id=$1',[req.session.userId,p.data.amountRial]);
    const w=await c.query('INSERT INTO withdrawals(user_id,amount_rial,payout_details) VALUES($1,$2,$3) RETURNING id,status,amount_rial,created_at',[req.session.userId,p.data.amountRial,encryptPayoutDetails(p.data.payoutDetails)]);
    await c.query("INSERT INTO ledger(user_id,entry_type,orb_delta,amount_rial,reference,note) VALUES($1,'withdrawal_reserve',0,$2,$3,'رزرو درآمد برای درخواست تسویه')",[req.session.userId,p.data.amountRial,String(w.rows[0].id)]);
    await c.query('COMMIT');
    res.status(201).json({withdrawal:w.rows[0],notice:'مبلغ از موجودی قابل برداشت رزرو شد؛ پرداخت پس از تأیید مالک انجام می‌شود.'});
  } catch(e){await c.query('ROLLBACK');throw e;} finally {c.release();}
}));
app.get('/api/gifts/catalog',(req,res)=>res.json({gifts:[
  {id:'heart',name:'قلب',orb:10,animation:'heart'},{id:'spark',name:'درخشش',orb:30,animation:'spark'},
  {id:'rocket',name:'موشک',orb:50,animation:'rocket'},{id:'crown',name:'تاج',orb:100,animation:'crown'},
  {id:'legend',name:'افسانه',orb:200,animation:'legend'}
]}));
app.post('/api/channels/:username/gifts',requireAuth,rateLimit({windowMs:60*1000,limit:30}),asyncRoute(async(req,res)=>{
  const p=z.object({orbAmount:z.number().int().positive().max(1000000),giftType:z.string().max(40).default('custom')}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'مقدار هدیه نامعتبر است.'});
  const recipient=await query("SELECT id,rank FROM users WHERE username=$1 AND role='user'",[req.params.username.toLowerCase()]);
  if(!recipient.rowCount)return res.status(404).json({error:'کانال پیدا نشد.'});
  if(String(recipient.rows[0].id)===String(req.session.userId))return res.status(400).json({error:'نمی‌توانید به خودتان هدیه بدهید.'});
  const legendarySetting=recipient.rows[0].rank==='legendary'?await query("SELECT setting_value FROM platform_settings WHERE setting_key='legendary_share_toman'"):null;
  const shareToman=recipient.rows[0].rank==='legendary'?Number(legendarySetting?.rows[0]?.setting_value ?? process.env.LEGENDARY_SHARE_TOMAN ?? 8000):( {normal:5000,gold:6000,star:7000,diamond:8000}[recipient.rows[0].rank]||5000 );
  const earnedRial=BigInt(p.data.orbAmount)*BigInt(shareToman)*10n;
  if(earnedRial>BigInt(Number.MAX_SAFE_INTEGER))return res.status(400).json({error:'مبلغ هدیه بیش از حد مجاز است.'});
  const c=await pool.connect();
  try{
    await c.query('BEGIN');
    const sender=await c.query('SELECT orb_balance FROM users WHERE id=$1 FOR UPDATE',[req.session.userId]);
    if(BigInt(sender.rows[0].orb_balance)<BigInt(p.data.orbAmount)){await c.query('ROLLBACK');return res.status(409).json({error:'موجودی ORB کافی نیست.'});}
    await c.query('UPDATE users SET orb_balance=orb_balance-$2 WHERE id=$1',[req.session.userId,p.data.orbAmount]);
    await c.query('UPDATE users SET earnings_balance_rial=earnings_balance_rial+$2 WHERE id=$1',[recipient.rows[0].id,earnedRial.toString()]);
    const gift=await c.query('INSERT INTO gifts(sender_id,recipient_id,orb_amount,gift_type) VALUES($1,$2,$3,$4) RETURNING id,orb_amount,gift_type,created_at',[req.session.userId,recipient.rows[0].id,p.data.orbAmount,p.data.giftType]);
    await c.query("INSERT INTO ledger(user_id,entry_type,orb_delta,amount_rial,reference,note) VALUES($1,'gift_sent',$2,0,$3,'ارسال هدیه ORB')",[req.session.userId,-p.data.orbAmount,String(gift.rows[0].id)]);
    await c.query("INSERT INTO ledger(user_id,entry_type,orb_delta,amount_rial,reference,note) VALUES($1,'earning',0,$2,$3,'درآمد هدیه؛ سهم رتبه '||$4)",[recipient.rows[0].id,earnedRial.toString(),String(gift.rows[0].id),recipient.rows[0].rank]);
    const msg=await c.query('INSERT INTO chat_messages(channel_owner_id,sender_id,message,gift_id) VALUES($1,$2,$3,$4) RETURNING id',[recipient.rows[0].id,req.session.userId,`هدیه ${p.data.giftType}: ${p.data.orbAmount} ORB`,gift.rows[0].id]);
    await c.query('COMMIT');res.status(201).json({gift:gift.rows[0],earnedRial:Number(earnedRial),chatMessageId:msg.rows[0].id,animation:p.data.giftType});
  }catch(e){await c.query('ROLLBACK');throw e;}finally{c.release();}
}));
app.get('/api/channels/:username/chat',asyncRoute(async(req,res)=>{
  const channel=await query('SELECT id FROM users WHERE username=$1',[req.params.username.toLowerCase()]);
  if(!channel.rowCount)return res.status(404).json({error:'کانال پیدا نشد.'});
  // Scheduled bot messages are emitted server-side, not by the browser, and are safe under concurrent viewers.
  await query(`WITH due AS (
    UPDATE stream_bot_messages SET last_sent_at=NOW()
    WHERE id IN (SELECT id FROM stream_bot_messages WHERE user_id=$1 AND enabled=true
      AND (last_sent_at IS NULL OR last_sent_at <= NOW()-make_interval(mins => interval_minutes))
      ORDER BY id LIMIT 20 FOR UPDATE SKIP LOCKED)
    RETURNING user_id,message
  ) INSERT INTO chat_messages(channel_owner_id,sender_id,message)
    SELECT user_id,user_id,'🤖 '||message FROM due`,[channel.rows[0].id]);
  const q=await query(`SELECT m.id,m.message,m.private_to_streamer,m.gift_id,m.created_at,u.username,u.display_name,u.rank,u.role,u.admin_scope,EXISTS(SELECT 1 FROM channel_moderators cm WHERE cm.channel_owner_id=m.channel_owner_id AND cm.moderator_id=m.sender_id) AS is_moderator
    FROM chat_messages m JOIN users u ON u.id=m.sender_id WHERE m.channel_owner_id=$1 AND m.deleted_at IS NULL
    AND (m.private_to_streamer=false OR $2=$1)
    ORDER BY m.id DESC LIMIT 100`,[channel.rows[0].id,req.session.userId||0]);
  res.json({messages:q.rows.reverse()});
}));
app.post('/api/channels/:username/chat',requireAuth,rateLimit({windowMs:60*1000,limit:30}),asyncRoute(async(req,res)=>{
  const p=z.object({message:z.string().trim().min(1).max(1000),privateToStreamer:z.boolean().default(false)}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'متن پیام نامعتبر است.'});
  const channel=await query('SELECT id FROM users WHERE username=$1',[req.params.username.toLowerCase()]);
  if(!channel.rowCount)return res.status(404).json({error:'کانال پیدا نشد.'});
  if(String(channel.rows[0].id)===String(req.session.userId))return res.status(400).json({error:'صاحب کانال نیازی به ارسال پیام عمومی از این مسیر ندارد.'});
  const ban=await query('SELECT 1 FROM channel_bans WHERE channel_owner_id=$1 AND banned_user_id=$2',[channel.rows[0].id,req.session.userId]);
  if(ban.rowCount)return res.status(403).json({error:'از گفت‌وگوی این کانال محروم شده‌اید.'});
  let privateToStreamer=false;
  if(p.data.privateToStreamer){const m=await query('SELECT 1 FROM channel_moderators WHERE channel_owner_id=$1 AND moderator_id=$2 AND private_to_streamer=true',[channel.rows[0].id,req.session.userId]);if(!m.rowCount)return res.status(403).json({error:'ارسال پیام خصوصی به استریمر فقط برای ناظر ویژه مجاز است.'});privateToStreamer=true;}
  const q=await query('INSERT INTO chat_messages(channel_owner_id,sender_id,message,private_to_streamer) VALUES($1,$2,$3,$4) RETURNING id,message,private_to_streamer,created_at',[channel.rows[0].id,req.session.userId,p.data.message,privateToStreamer]);
  res.status(201).json({message:q.rows[0]});
}));
app.get('/api/creator/bot-messages',requireAuth,asyncRoute(async(req,res)=>{
  const q=await query('SELECT id,message,interval_minutes,enabled,last_sent_at,created_at FROM stream_bot_messages WHERE user_id=$1 ORDER BY id DESC',[req.session.userId]);res.json({messages:q.rows});
}));
app.post('/api/creator/bot-messages',requireAuth,asyncRoute(async(req,res)=>{
  const p=z.object({message:z.string().trim().min(2).max(500),intervalMinutes:z.number().int().min(1).max(1440)}).safeParse(req.body);if(!p.success)return res.status(400).json({error:'متن پیام یا فاصله زمانی نامعتبر است.'});
  const q=await query('INSERT INTO stream_bot_messages(user_id,message,interval_minutes) VALUES($1,$2,$3) RETURNING id,message,interval_minutes,enabled,last_sent_at',[req.session.userId,p.data.message,p.data.intervalMinutes]);res.status(201).json({message:q.rows[0]});
}));
app.delete('/api/creator/bot-messages/:id',requireAuth,asyncRoute(async(req,res)=>{
  const q=await query('DELETE FROM stream_bot_messages WHERE id=$1 AND user_id=$2 RETURNING id',[req.params.id,req.session.userId]);if(!q.rowCount)return res.status(404).json({error:'پیام ربات پیدا نشد.'});res.json({deleted:true});
}));
app.post('/api/channels/:username/moderators',requireAuth,asyncRoute(async(req,res)=>{
  const p=z.object({username:z.string().min(3).max(30),privateToStreamer:z.boolean().default(false)}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'اطلاعات ناظر نامعتبر است.'});
  const owner=await query('SELECT id FROM users WHERE username=$1',[req.params.username.toLowerCase()]);
  if(!owner.rowCount)return res.status(404).json({error:'کانال پیدا نشد.'});
  if(String(owner.rows[0].id)!==String(req.session.userId))return res.status(403).json({error:'فقط صاحب کانال می‌تواند ناظر تعیین کند.'});
  const mod=await query("SELECT id FROM users WHERE username=$1 AND role='user'",[p.data.username.toLowerCase()]);
  if(!mod.rowCount)return res.status(404).json({error:'کاربر ناظر پیدا نشد.'});
  await query('INSERT INTO channel_moderators(channel_owner_id,moderator_id,private_to_streamer) VALUES($1,$2,$3) ON CONFLICT(channel_owner_id,moderator_id) DO UPDATE SET private_to_streamer=EXCLUDED.private_to_streamer',[owner.rows[0].id,mod.rows[0].id,p.data.privateToStreamer]);
  res.status(201).json({ok:true});
}));
app.delete('/api/channels/:username/chat/:messageId',requireAuth,asyncRoute(async(req,res)=>{
  const owner=await query('SELECT id FROM users WHERE username=$1',[req.params.username.toLowerCase()]);if(!owner.rowCount)return res.status(404).json({error:'کانال پیدا نشد.'});
  const me=await query('SELECT role,admin_scope FROM users WHERE id=$1',[req.session.userId]);
  const mod=await query('SELECT 1 FROM channel_moderators WHERE channel_owner_id=$1 AND moderator_id=$2',[owner.rows[0].id,req.session.userId]);
  const allowed=String(owner.rows[0].id)===String(req.session.userId)||mod.rowCount||(me.rowCount&&me.rows[0].role==='owner')||(me.rowCount&&me.rows[0].role==='admin'&&me.rows[0].admin_scope==='moderator');
  if(!allowed)return res.status(403).json({error:'اجازه حذف پیام را ندارید.'});
  const q=await query('UPDATE chat_messages SET deleted_at=NOW(),deleted_by=$3 WHERE id=$1 AND channel_owner_id=$2 AND deleted_at IS NULL RETURNING id',[req.params.messageId,owner.rows[0].id,req.session.userId]);
  if(!q.rowCount)return res.status(404).json({error:'پیام پیدا نشد.'});res.json({deleted:true});
}));
app.post('/api/channels/:username/subscribe',requireAuth,asyncRoute(async(req,res)=>{
  const p=z.object({tier:z.enum(['basic','plus','premium']).default('basic')}).safeParse(req.body);if(!p.success)return res.status(400).json({error:'طرح اشتراک نامعتبر است.'});
  const owner=await query("SELECT id,rank FROM users WHERE username=$1 AND role='user'",[req.params.username.toLowerCase()]);if(!owner.rowCount)return res.status(404).json({error:'کانال پیدا نشد.'});
  if(String(owner.rows[0].id)===String(req.session.userId))return res.status(400).json({error:'نمی‌توانید مشترک کانال خودتان شوید.'});
  const existing=await query("SELECT status,expires_at FROM subscriptions WHERE subscriber_id=$1 AND channel_owner_id=$2",[req.session.userId,owner.rows[0].id]);if(existing.rowCount&&existing.rows[0].status==='active'&&existing.rows[0].expires_at&&new Date(existing.rows[0].expires_at)>new Date())return res.status(409).json({error:'اشتراک فعال دارید.'});
  const prices={basic:50,plus:150,premium:300};const price=prices[p.data.tier];const earnedRial=(BigInt(price)*BigInt(process.env.ORB_PRICE_RIAL||100000)*70n)/100n;const c=await pool.connect();
  try{await c.query('BEGIN');const u=await c.query('SELECT orb_balance FROM users WHERE id=$1 FOR UPDATE',[req.session.userId]);
    if(BigInt(u.rows[0].orb_balance)<BigInt(price)){await c.query('ROLLBACK');return res.status(409).json({error:'موجودی ORB برای اشتراک کافی نیست.'});}
    await c.query('UPDATE users SET orb_balance=orb_balance-$2 WHERE id=$1',[req.session.userId,price]);
    const sub=await c.query(`INSERT INTO subscriptions(subscriber_id,channel_owner_id,tier,status,expires_at) VALUES($1,$2,$3,'active',NOW()+INTERVAL '30 days')
      ON CONFLICT(subscriber_id,channel_owner_id) DO UPDATE SET tier=EXCLUDED.tier,status='active',expires_at=NOW()+INTERVAL '30 days',created_at=NOW() RETURNING id,tier,status,expires_at,created_at`,[req.session.userId,owner.rows[0].id,p.data.tier]);
    await c.query("INSERT INTO ledger(user_id,entry_type,orb_delta,amount_rial,reference,note) VALUES($1,'subscription',-$2,0,$3,'خرید اشتراک کانال')",[req.session.userId,price,String(sub.rows[0].id)]);
    await c.query('UPDATE users SET earnings_balance_rial=earnings_balance_rial+$2 WHERE id=$1',[owner.rows[0].id,earnedRial.toString()]);
    await c.query("INSERT INTO ledger(user_id,entry_type,orb_delta,amount_rial,reference,note) VALUES($1,'earning',0,$2,$3,'درآمد اشتراک با سهم سازنده ۷۰ درصد')",[owner.rows[0].id,earnedRial.toString(),String(sub.rows[0].id)]);
    await c.query('COMMIT');res.status(201).json({subscription:sub.rows[0],priceOrb:price,platformSharePercent:30});
  }catch(e){await c.query('ROLLBACK');throw e;}finally{c.release();}
}));
app.post('/api/channels/:username/bans',requireAuth,asyncRoute(async(req,res)=>{
  const p=z.object({username:z.string().min(3).max(30),reason:z.string().max(500).default('')}).safeParse(req.body);if(!p.success)return res.status(400).json({error:'اطلاعات محروم‌سازی نامعتبر است.'});
  const owner=await query('SELECT id FROM users WHERE username=$1',[req.params.username.toLowerCase()]);if(!owner.rowCount)return res.status(404).json({error:'کانال پیدا نشد.'});const target=await query("SELECT id FROM users WHERE username=$1 AND role='user'",[p.data.username.toLowerCase()]);if(!target.rowCount)return res.status(404).json({error:'کاربر پیدا نشد.'});if(String(owner.rows[0].id)===String(target.rows[0].id))return res.status(400).json({error:'نمی‌توانید صاحب کانال را محروم کنید.'});
  const actor=await query('SELECT role,admin_scope FROM users WHERE id=$1',[req.session.userId]);const isOwner=String(owner.rows[0].id)===String(req.session.userId);const globalOwner=actor.rowCount&&actor.rows[0].role==='owner';const isAdmin=actor.rowCount&&actor.rows[0].role==='admin';const channelMod=await query('SELECT 1 FROM channel_moderators WHERE channel_owner_id=$1 AND moderator_id=$2',[owner.rows[0].id,req.session.userId]);
  if(isAdmin){if(!['moderator','ban_review'].includes(actor.rows[0].admin_scope))return res.status(403).json({error:'این نقش مجوز درخواست محرومیت ندارد.'});const q=await query("INSERT INTO channel_moderation_requests(channel_owner_id,target_user_id,action,reason,requested_by) VALUES($1,$2,'ban',$3,$4) RETURNING id,status",[owner.rows[0].id,target.rows[0].id,p.data.reason,req.session.userId]);return res.status(202).json({pendingApproval:true,request:q.rows[0],notice:'درخواست محرومیت برای تأیید مالک ارسال شد.'});}
  if(!isOwner&&!globalOwner&&!channelMod.rowCount)return res.status(403).json({error:'اجازه مدیریت این کانال را ندارید.'});
  await query('INSERT INTO channel_bans(channel_owner_id,banned_user_id,reason,created_by) VALUES($1,$2,$3,$4) ON CONFLICT(channel_owner_id,banned_user_id) DO UPDATE SET reason=EXCLUDED.reason,created_by=EXCLUDED.created_by',[owner.rows[0].id,target.rows[0].id,p.data.reason,req.session.userId]);res.status(201).json({ok:true,pendingApproval:false});
}));
app.get('/api/channels/:username/bans',requireAuth,asyncRoute(async(req,res)=>{
  const owner=await query('SELECT id FROM users WHERE username=$1',[req.params.username.toLowerCase()]);
  if(!owner.rowCount)return res.status(404).json({error:'کانال پیدا نشد.'});
  const mod=await query('SELECT 1 FROM channel_moderators WHERE channel_owner_id=$1 AND moderator_id=$2',[owner.rows[0].id,req.session.userId]);
  const me=await query('SELECT role,admin_scope FROM users WHERE id=$1',[req.session.userId]);
  if(String(owner.rows[0].id)!==String(req.session.userId)&&!mod.rowCount&&!(me.rowCount&&me.rows[0].role==='owner')&&!(me.rowCount&&me.rows[0].role==='admin'&&me.rows[0].admin_scope==='moderator'))return res.status(403).json({error:'اجازه مشاهده فهرست محروم‌ها را ندارید.'});
  const q=await query('SELECT b.banned_user_id,u.username,b.reason,b.created_at FROM channel_bans b JOIN users u ON u.id=b.banned_user_id WHERE b.channel_owner_id=$1 ORDER BY b.created_at DESC',[owner.rows[0].id]);res.json({bans:q.rows});
}));
app.delete('/api/channels/:username/bans/:bannedUsername',requireAuth,asyncRoute(async(req,res)=>{
  const owner=await query('SELECT id FROM users WHERE username=$1',[req.params.username.toLowerCase()]);if(!owner.rowCount)return res.status(404).json({error:'کانال پیدا نشد.'});const target=await query("SELECT id FROM users WHERE username=$1 AND role='user'",[req.params.bannedUsername.toLowerCase()]);if(!target.rowCount)return res.status(404).json({error:'کاربر پیدا نشد.'});
  const me=await query('SELECT role,admin_scope FROM users WHERE id=$1',[req.session.userId]);const channelMod=await query('SELECT 1 FROM channel_moderators WHERE channel_owner_id=$1 AND moderator_id=$2',[owner.rows[0].id,req.session.userId]);const isOwner=String(owner.rows[0].id)===String(req.session.userId);const globalOwner=me.rowCount&&me.rows[0].role==='owner';const isAdmin=me.rowCount&&me.rows[0].role==='admin';
  if(isAdmin){if(!['moderator','ban_review'].includes(me.rows[0].admin_scope))return res.status(403).json({error:'این نقش مجوز درخواست رفع محرومیت ندارد.'});const q=await query("INSERT INTO channel_moderation_requests(channel_owner_id,target_user_id,action,reason,requested_by) VALUES($1,$2,'unban','', $3) RETURNING id,status",[owner.rows[0].id,target.rows[0].id,req.session.userId]);return res.status(202).json({removed:false,pendingApproval:true,request:q.rows[0],notice:'درخواست رفع محرومیت برای تأیید مالک ارسال شد.'});}
  if(!isOwner&&!globalOwner&&!channelMod.rowCount)return res.status(403).json({error:'اجازه رفع محرومیت ندارید.'});const q=await query('DELETE FROM channel_bans WHERE channel_owner_id=$1 AND banned_user_id=$2 RETURNING banned_user_id',[owner.rows[0].id,target.rows[0].id]);res.json({removed:!!q.rowCount,pendingApproval:false});
}));
app.post('/api/rank-requests',requireAuth,asyncRoute(async(req,res)=>{
  const p=z.object({rank:z.enum(['gold','star','diamond','legendary']),message:z.string().max(1500).default('')}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'رتبه انتخابی نامعتبر است.'});
  const pending=await query("SELECT id FROM rank_requests WHERE user_id=$1 AND status='pending' LIMIT 1",[req.session.userId]);if(pending.rowCount)return res.status(409).json({error:'درخواست رتبهٔ در انتظار دارید؛ ابتدا منتظر بررسی آن بمانید.'});
  const q=await query("INSERT INTO rank_requests(user_id,requested_rank,message) VALUES($1,$2,$3) RETURNING id,status,requested_rank",[req.session.userId,p.data.rank,p.data.message]);
  res.status(201).json({request:q.rows[0]});
}));
app.post('/api/support',requireAuth,asyncRoute(async(req,res)=>{
  const p=z.object({subject:z.string().min(3).max(160),message:z.string().min(5).max(5000)}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'موضوع یا متن درخواست نامعتبر است.'});
  const q=await query('INSERT INTO support_tickets(user_id,subject,message) VALUES($1,$2,$3) RETURNING id,status,created_at',[req.session.userId,p.data.subject,p.data.message]);
  await query('INSERT INTO support_messages(ticket_id,sender_id,message) VALUES($1,$2,$3)',[q.rows[0].id,req.session.userId,p.data.message]);
  res.status(201).json({ticket:q.rows[0]});
}));
app.get('/api/support/mine',requireAuth,asyncRoute(async(req,res)=>{
  const q=await query(`SELECT t.id,t.subject,t.status,t.created_at,t.replied_at,
    (SELECT message FROM support_messages sm WHERE sm.ticket_id=t.id ORDER BY sm.id DESC LIMIT 1) AS last_message
    FROM support_tickets t WHERE t.user_id=$1 ORDER BY t.id DESC LIMIT 100`,[req.session.userId]);res.json({tickets:q.rows});
}));
app.get('/api/support/:ticketId/messages',requireAuth,asyncRoute(async(req,res)=>{
  const t=await query('SELECT id,user_id FROM support_tickets WHERE id=$1',[req.params.ticketId]);if(!t.rowCount)return res.status(404).json({error:'تیکت پیدا نشد.'});
  const me=await query('SELECT role,admin_scope FROM users WHERE id=$1',[req.session.userId]);const staff=me.rowCount&&(me.rows[0].role==='owner'||(me.rows[0].role==='admin'&&me.rows[0].admin_scope==='support'));if(String(t.rows[0].user_id)!==String(req.session.userId)&&!staff)return res.status(403).json({error:'اجازه مشاهده این تیکت را ندارید.'});
  const q=await query('SELECT sm.id,sm.message,sm.created_at,u.username,u.display_name,u.role FROM support_messages sm JOIN users u ON u.id=sm.sender_id WHERE sm.ticket_id=$1 ORDER BY sm.id',[req.params.ticketId]);res.json({messages:q.rows});
}));
app.post('/api/support/:ticketId/messages',requireAuth,asyncRoute(async(req,res)=>{
  const p=z.object({message:z.string().trim().min(1).max(5000)}).safeParse(req.body);if(!p.success)return res.status(400).json({error:'متن پیام نامعتبر است.'});
  const t=await query('SELECT id,user_id,status FROM support_tickets WHERE id=$1',[req.params.ticketId]);if(!t.rowCount)return res.status(404).json({error:'تیکت پیدا نشد.'});
  const me=await query('SELECT role,admin_scope FROM users WHERE id=$1',[req.session.userId]);const staff=me.rowCount&&(me.rows[0].role==='owner'||(me.rows[0].role==='admin'&&me.rows[0].admin_scope==='support'));const isOwner=String(t.rows[0].user_id)===String(req.session.userId);if(!isOwner&&!staff)return res.status(403).json({error:'اجازه ارسال پیام در این تیکت را ندارید.'});
  const q=await query('INSERT INTO support_messages(ticket_id,sender_id,message) VALUES($1,$2,$3) RETURNING id,message,created_at',[req.params.ticketId,req.session.userId,p.data.message]);
  if(staff)await query("UPDATE support_tickets SET status='answered',reply=$2,replied_by=$3,replied_at=NOW() WHERE id=$1",[req.params.ticketId,p.data.message,req.session.userId]);else await query("UPDATE support_tickets SET status='open' WHERE id=$1",[req.params.ticketId]);
  res.status(201).json({message:q.rows[0]});
}));
app.post('/api/support/with-attachments',requireAuth,rateLimit({windowMs:60*60*1000,limit:10}),upload.array('attachments',4),asyncRoute(async(req,res)=>{
  const p=z.object({subject:z.string().min(3).max(160),message:z.string().min(5).max(5000)}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'موضوع یا متن درخواست نامعتبر است.'});
  const files=req.files||[];if(files.some(f=>!validUploadSignature(f)))return res.status(400).json({error:'نوع یا امضای واقعی یکی از فایل‌های پیوست معتبر نیست.'});
  const c=await pool.connect();const written=[];
  try{
    await fs.mkdir(privateUploadDir,{recursive:true,mode:0o700});await c.query('BEGIN');
    const ticket=await c.query('INSERT INTO support_tickets(user_id,subject,message) VALUES($1,$2,$3) RETURNING id,status,created_at',[req.session.userId,p.data.subject,p.data.message]);
    await c.query('INSERT INTO support_messages(ticket_id,sender_id,message) VALUES($1,$2,$3)',[ticket.rows[0].id,req.session.userId,p.data.message]);
    for(const f of files){const ext=({'image/jpeg':'.jpg','image/png':'.png','image/webp':'.webp','video/mp4':'.mp4','video/webm':'.webm'})[f.mimetype];const storageName=crypto.randomUUID()+ext;const full=path.join(privateUploadDir,storageName);await fs.writeFile(full,f.buffer,{flag:'wx',mode:0o600});written.push(full);await c.query('INSERT INTO support_attachments(ticket_id,storage_name,original_name,mime_type,size_bytes) VALUES($1,$2,$3,$4,$5)',[ticket.rows[0].id,storageName,String(f.originalname||'attachment').replace(/[\\/\0-\x1f]/g,'_').slice(0,180),f.mimetype,f.size]);}
    await c.query('COMMIT');res.status(201).json({ticket:ticket.rows[0],attachments:files.length});
  }catch(e){await c.query('ROLLBACK');await Promise.all(written.map(f=>fs.unlink(f).catch(()=>{})));throw e;}finally{c.release();}
}));
app.get('/api/support/:ticketId/attachments',requireAuth,asyncRoute(async(req,res)=>{
  const t=await query('SELECT id,user_id FROM support_tickets WHERE id=$1',[req.params.ticketId]);if(!t.rowCount)return res.status(404).json({error:'تیکت پیدا نشد.'});
  const me=await query('SELECT role,admin_scope FROM users WHERE id=$1',[req.session.userId]);const allowed=String(t.rows[0].user_id)===String(req.session.userId)||(me.rowCount&&(me.rows[0].role==='owner'||(me.rows[0].role==='admin'&&me.rows[0].admin_scope==='support')));if(!allowed)return res.status(403).json({error:'اجازه مشاهده پیوست‌ها را ندارید.'});
  const q=await query('SELECT id,original_name,mime_type,size_bytes,created_at FROM support_attachments WHERE ticket_id=$1 ORDER BY id',[req.params.ticketId]);res.json({attachments:q.rows.map(a=>({...a,url:`/api/support/${req.params.ticketId}/attachments/${a.id}`}))});
}));
app.get('/api/support/:ticketId/attachments/:attachmentId',requireAuth,asyncRoute(async(req,res)=>{
  const q=await query('SELECT a.storage_name,a.original_name,a.mime_type,t.user_id FROM support_attachments a JOIN support_tickets t ON t.id=a.ticket_id WHERE a.id=$1 AND t.id=$2',[req.params.attachmentId,req.params.ticketId]);if(!q.rowCount)return res.status(404).json({error:'پیوست پیدا نشد.'});
  const me=await query('SELECT role,admin_scope FROM users WHERE id=$1',[req.session.userId]);const allowed=String(q.rows[0].user_id)===String(req.session.userId)||(me.rowCount&&(me.rows[0].role==='owner'||(me.rows[0].role==='admin'&&me.rows[0].admin_scope==='support')));if(!allowed)return res.status(403).json({error:'اجازه دریافت پیوست را ندارید.'});
  const file=path.join(privateUploadDir,path.basename(q.rows[0].storage_name));res.set('X-Content-Type-Options','nosniff').set('Content-Type',q.rows[0].mime_type).set('Content-Disposition',`attachment; filename="${String(q.rows[0].original_name).replace(/["\\\r\n]/g,'_')}"`);res.sendFile(file,err=>{if(err&&!res.headersSent)res.status(err.code==='ENOENT'?404:500).end()});
}));

app.get('/api/owner/overview',requireOwner,asyncRoute(async(req,res)=>{
  const [users,payments,donations,withdrawals,ranks,tickets,admins]=await Promise.all([
    query('SELECT count(*)::int AS n FROM users'),
    query("SELECT count(*)::int AS n,coalesce(sum(amount_rial),0)::bigint AS total FROM payments WHERE status='paid'"),
    query("SELECT count(*)::int AS n,coalesce(sum(amount_rial),0)::bigint AS total FROM donations WHERE status='paid'"),
    query("SELECT count(*)::int AS n FROM withdrawals WHERE status='pending'"),
    query("SELECT count(*)::int AS n FROM rank_requests WHERE status='pending'"),
    query("SELECT count(*)::int AS n FROM support_tickets WHERE status='open'"),
    query("SELECT id,username,display_name,admin_scope,created_at FROM users WHERE role='admin' AND is_active=true ORDER BY id")
  ]);
  res.json({users:users.rows[0].n,paidPayments:payments.rows[0],paidDonations:donations.rows[0],pendingWithdrawals:withdrawals.rows[0].n,pendingRanks:ranks.rows[0].n,openTickets:tickets.rows[0].n,admins:admins.rows});
}));
app.post('/api/owner/admins',requireOwner,asyncRoute(async(req,res)=>{
  const p=z.object({username:z.string().min(3).max(30).regex(/^[a-zA-Z0-9_]+$/),displayName:z.string().min(2).max(80),password:z.string().min(16).max(128),scope:z.enum(scopes)}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'اطلاعات نامعتبر است؛ رمز ادمین باید حداقل ۱۶ نویسه باشد.'});
  const hash=await bcrypt.hash(p.data.password,12);const c=await pool.connect();
  try{await c.query('BEGIN');await c.query('SELECT pg_advisory_xact_lock(882312)');const count=await c.query("SELECT count(*)::int AS n FROM users WHERE role='admin' AND is_active=true");if(count.rows[0].n>=40){await c.query('ROLLBACK');return res.status(409).json({error:'حداکثر ۴۰ ادمین مجاز است.'});}
    const q=await c.query("INSERT INTO users(username,password_hash,display_name,role,admin_scope,email_verified) VALUES($1,$2,$3,'admin',$4,true) RETURNING id,username,display_name,admin_scope",[p.data.username.toLowerCase(),hash,p.data.displayName,p.data.scope]);await c.query('INSERT INTO audit_logs(actor_id,action,target_user_id,details) VALUES($1,$2,$3,$4)',[req.user.id,'admin_created',q.rows[0].id,JSON.stringify({scope:p.data.scope})]);await c.query('COMMIT');res.status(201).json({admin:q.rows[0]});
  }catch(e){await c.query('ROLLBACK');if(e.code==='23505')return res.status(409).json({error:'نام کاربری تکراری است.'});throw e;}finally{c.release();}
}));
app.delete('/api/owner/admins/:id',requireOwner,asyncRoute(async(req,res)=>{
  const q=await query("UPDATE users SET is_active=false WHERE id=$1 AND role='admin' AND is_active=true RETURNING id,username,admin_scope",[req.params.id]);if(!q.rowCount)return res.status(404).json({error:'حساب ادمین پیدا نشد.'});await audit(req.user.id,'admin_deleted',null,{adminId:q.rows[0].id,username:q.rows[0].username,scope:q.rows[0].admin_scope});res.json({deleted:true,admin:q.rows[0]});
}));
app.get('/api/owner/users',requireOwner,asyncRoute(async(req,res)=>{
  const q=await query("SELECT id,username,display_name,rank,followers_count,orb_balance,earnings_balance_rial,created_at FROM users WHERE role='user' ORDER BY id DESC LIMIT 100");res.json({users:q.rows});
}));
app.get('/api/admin/queues',requireAdmin,asyncRoute(async(req,res)=>{
  const scope=req.user.role==='owner'?'all':req.user.admin_scope;
  const isOwner=req.user.role==='owner';
  const [ranks,withdrawals,tickets,moderation]=await Promise.all([
    (isOwner || req.user.admin_scope==='rank_review') ? query("SELECT rr.id,rr.requested_rank,rr.message,rr.status,rr.created_at,u.username FROM rank_requests rr JOIN users u ON u.id=rr.user_id WHERE rr.status='pending' ORDER BY rr.id LIMIT 100") : Promise.resolve({rows:[]}),
    (isOwner || req.user.admin_scope==='finance') ? query("SELECT w.id,w.amount_rial,w.status,w.created_at,u.username FROM withdrawals w JOIN users u ON u.id=w.user_id WHERE w.status IN ('pending','approved') ORDER BY w.id LIMIT 100") : Promise.resolve({rows:[]}),
    (isOwner || req.user.admin_scope==='support') ? query("SELECT t.id,t.subject,t.message,t.status,t.created_at,u.username FROM support_tickets t JOIN users u ON u.id=t.user_id WHERE t.status IN ('open','answered') ORDER BY t.id LIMIT 100") : Promise.resolve({rows:[]}),
    (isOwner || req.user.admin_scope==='ban_review') ? query("SELECT mr.id,mr.action,mr.reason,mr.created_at,co.username AS channel_username,tu.username AS target_username,ru.username AS requester FROM channel_moderation_requests mr JOIN users co ON co.id=mr.channel_owner_id JOIN users tu ON tu.id=mr.target_user_id JOIN users ru ON ru.id=mr.requested_by WHERE mr.status='pending' ORDER BY mr.id LIMIT 100") : Promise.resolve({rows:[]})
  ]);
  res.json({scope,ranks:ranks.rows,withdrawals:withdrawals.rows,tickets:tickets.rows,moderation:moderation.rows});
}));
app.post('/api/owner/moderation-requests/:id/review',requireOwner,asyncRoute(async(req,res)=>{
  const p=z.object({approve:z.boolean()}).safeParse(req.body);if(!p.success)return res.status(400).json({error:'تصمیم نامعتبر است.'});const c=await pool.connect();try{await c.query('BEGIN');const q=await c.query("SELECT * FROM channel_moderation_requests WHERE id=$1 FOR UPDATE",[req.params.id]);if(!q.rowCount||q.rows[0].status!=='pending'){await c.query('ROLLBACK');return res.status(409).json({error:'درخواست در انتظار پیدا نشد.'});}const r=q.rows[0];if(p.data.approve){if(r.action==='ban')await c.query('INSERT INTO channel_bans(channel_owner_id,banned_user_id,reason,created_by) VALUES($1,$2,$3,$4) ON CONFLICT(channel_owner_id,banned_user_id) DO UPDATE SET reason=EXCLUDED.reason,created_by=EXCLUDED.created_by',[r.channel_owner_id,r.target_user_id,r.reason,req.user.id]);else await c.query('DELETE FROM channel_bans WHERE channel_owner_id=$1 AND banned_user_id=$2',[r.channel_owner_id,r.target_user_id]);}await c.query('UPDATE channel_moderation_requests SET status=$2,reviewed_by=$3,reviewed_at=NOW() WHERE id=$1',[r.id,p.data.approve?'approved':'rejected',req.user.id]);await c.query('INSERT INTO audit_logs(actor_id,action,target_user_id,details) VALUES($1,$2,$3,$4)',[req.user.id,'moderation_request_'+(p.data.approve?'approved':'rejected'),r.target_user_id,JSON.stringify({requestId:r.id,channelOwnerId:r.channel_owner_id,action:r.action})]);await c.query('COMMIT');res.json({ok:true,status:p.data.approve?'approved':'rejected'});}catch(e){await c.query('ROLLBACK');throw e;}finally{c.release();}
}));
app.post('/api/owner/rank-requests/:id/review',requireOwner,asyncRoute(async(req,res)=>{
  const p=z.object({approve:z.boolean(),rank:z.enum(ranks).optional()}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'درخواست نامعتبر است.'});
  const c=await pool.connect();
  try{
    await c.query('BEGIN');
    const q=await c.query("SELECT * FROM rank_requests WHERE id=$1 FOR UPDATE",[req.params.id]);
    if(!q.rowCount||q.rows[0].status!=='pending'){await c.query('ROLLBACK');return res.status(404).json({error:'درخواست باز پیدا نشد.'});}
    const rank=p.data.rank||q.rows[0].requested_rank;
    await c.query("UPDATE rank_requests SET status=$2,reviewed_by=$3 WHERE id=$1",[req.params.id,p.data.approve?'approved':'rejected',req.user.id]);
    if(p.data.approve) await c.query('UPDATE users SET rank=$2 WHERE id=$1',[q.rows[0].user_id,rank]);
    await c.query('INSERT INTO audit_logs(actor_id,action,target_user_id,details) VALUES($1,$2,$3,$4)',[req.user.id,p.data.approve?'rank_approved':'rank_rejected',q.rows[0].user_id,JSON.stringify({rank})]);
    await c.query('COMMIT');res.json({ok:true});
  }catch(e){await c.query('ROLLBACK');throw e;}finally{c.release();}
}));
app.get('/api/owner/withdrawals/:id/details',requireOwner,asyncRoute(async(req,res)=>{
  const q=await query('SELECT id,user_id,amount_rial,status,payout_details FROM withdrawals WHERE id=$1',[req.params.id]);if(!q.rowCount)return res.status(404).json({error:'درخواست برداشت پیدا نشد.'});res.json({withdrawal:{id:q.rows[0].id,userId:q.rows[0].user_id,amountRial:Number(q.rows[0].amount_rial),status:q.rows[0].status,payoutDetails:decryptPayoutDetails(q.rows[0].payout_details)}});
}));
app.post('/api/owner/withdrawals/:id/review',requireOwner,asyncRoute(async(req,res)=>{
  const p=z.object({action:z.enum(['approve','reject','paid'])}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'عملیات نامعتبر است.'});
  const status={approve:'approved',reject:'rejected',paid:'paid'}[p.data.action];
  const c=await pool.connect(); let result;
  try {
    await c.query('BEGIN');
    const locked=await c.query('SELECT * FROM withdrawals WHERE id=$1 FOR UPDATE',[req.params.id]);
    if(!locked.rowCount || (status==='paid' && locked.rows[0].status!=='approved') || (status==='approve' && locked.rows[0].status!=='pending') || (status==='rejected' && locked.rows[0].status!=='pending')) { await c.query('ROLLBACK'); return res.status(409).json({error:'وضعیت درخواست اجازه این عملیات را نمی‌دهد.'}); }
    result=(await c.query('UPDATE withdrawals SET status=$2,reviewed_by=$3,reviewed_at=NOW() WHERE id=$1 RETURNING id,user_id,status,amount_rial',[req.params.id,status,req.user.id])).rows[0];
    if(status==='rejected') {
      await c.query('UPDATE users SET earnings_balance_rial=earnings_balance_rial+$2 WHERE id=$1',[result.user_id,result.amount_rial]);
      await c.query("INSERT INTO ledger(user_id,entry_type,orb_delta,amount_rial,reference,note) VALUES($1,'withdrawal_refund',0,$2,$3,'بازگشت موجودی درخواست تسویه ردشده')",[result.user_id,result.amount_rial,String(result.id)]);
    }
    await c.query('INSERT INTO audit_logs(actor_id,action,target_user_id,details) VALUES($1,$2,$3,$4)',[req.user.id,'withdrawal_'+status,result.user_id,JSON.stringify({withdrawalId:result.id,amountRial:result.amount_rial})]);
    await c.query('COMMIT');
  } catch(e){await c.query('ROLLBACK');throw e;} finally {c.release();}
  res.json({withdrawal:result,notice:status==='paid'?'وضعیت پرداخت‌شده ثبت شد؛ انتقال وجه بانکی باید جداگانه انجام و تطبیق شود.':'وضعیت درخواست تغییر کرد.'});
}));
app.get('/api/owner/settings',requireOwner,asyncRoute(async(req,res)=>{
  const q=await query("SELECT setting_value FROM platform_settings WHERE setting_key='legendary_share_toman'");
  res.json({legendaryShareToman:Number(q.rows[0]?.setting_value ?? 8000),rankSharesToman:{normal:5000,gold:6000,star:7000,diamond:8000}});
}));
app.put('/api/owner/settings',requireOwner,asyncRoute(async(req,res)=>{
  const p=z.object({legendaryShareToman:z.number().int().min(0).max(8000)}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'سهم رتبه افسانه‌ای باید عددی بین صفر تا ۸۰۰۰ تومان باشد.'});
  await query("INSERT INTO platform_settings(setting_key,setting_value,updated_by) VALUES('legendary_share_toman',$1::jsonb,$2) ON CONFLICT(setting_key) DO UPDATE SET setting_value=EXCLUDED.setting_value,updated_by=EXCLUDED.updated_by,updated_at=NOW()",[JSON.stringify(p.data.legendaryShareToman),req.user.id]);
  await audit(req.user.id,'legendary_share_changed',null,{shareToman:p.data.legendaryShareToman});res.json({legendaryShareToman:p.data.legendaryShareToman});
}));
app.post('/api/owner/users/:id/adjust-wallet',requireOwner,asyncRoute(async(req,res)=>{
  const p=z.object({orbDelta:z.number().int().min(-1000000000).max(1000000000),note:z.string().min(3).max(500)}).safeParse(req.body);
  if(!p.success||p.data.orbDelta===0)return res.status(400).json({error:'مقدار تغییر موجودی یا توضیح نامعتبر است.'});
  const c=await pool.connect();try{await c.query('BEGIN');
    const q=await c.query('SELECT id,orb_balance FROM users WHERE id=$1 AND role=\'user\' FOR UPDATE',[req.params.id]);
    if(!q.rowCount){await c.query('ROLLBACK');return res.status(404).json({error:'کاربر پیدا نشد.'});}
    if(BigInt(q.rows[0].orb_balance)+BigInt(p.data.orbDelta)<0n){await c.query('ROLLBACK');return res.status(409).json({error:'موجودی ORB نمی‌تواند منفی شود.'});}
    const u=await c.query('UPDATE users SET orb_balance=orb_balance+$2 WHERE id=$1 RETURNING id,username,orb_balance',[req.params.id,p.data.orbDelta]);
    await c.query("INSERT INTO ledger(user_id,entry_type,orb_delta,reference,note) VALUES($1,'owner_adjustment',$2,$3,$4)",[req.params.id,p.data.orbDelta,`owner:${req.user.id}`,p.data.note]);
    await c.query('INSERT INTO audit_logs(actor_id,action,target_user_id,details) VALUES($1,$2,$3,$4)',[req.user.id,'wallet_adjustment',req.params.id,JSON.stringify({orbDelta:p.data.orbDelta,note:p.data.note})]);await c.query('COMMIT');res.json({user:u.rows[0]});
  }catch(e){await c.query('ROLLBACK');throw e;}finally{c.release();}
}));
app.post('/api/owner/users/:id/followers',requireOwner,asyncRoute(async(req,res)=>{
  const p=z.object({followerUsername:z.string().min(3).max(30).regex(/^[a-zA-Z0-9_]+$/),action:z.enum(['add','remove'])}).safeParse(req.body);if(!p.success)return res.status(400).json({error:'کاربر دنبال‌کننده یا عملیات نامعتبر است.'});
  const c=await pool.connect();try{await c.query('BEGIN');const target=await c.query("SELECT id FROM users WHERE id=$1 AND role='user' FOR UPDATE",[req.params.id]);const follower=await c.query("SELECT id FROM users WHERE username=$1 AND role='user' FOR UPDATE",[p.data.followerUsername.toLowerCase()]);if(!target.rowCount||!follower.rowCount){await c.query('ROLLBACK');return res.status(404).json({error:'کانال یا کاربر دنبال‌کننده پیدا نشد.'});}if(String(target.rows[0].id)===String(follower.rows[0].id)){await c.query('ROLLBACK');return res.status(400).json({error:'کاربر نمی‌تواند خودش را دنبال کند.'});}
  let changed;if(p.data.action==='add')changed=await c.query('INSERT INTO follows(follower_id,followed_id) VALUES($1,$2) ON CONFLICT DO NOTHING RETURNING followed_id',[follower.rows[0].id,target.rows[0].id]);else changed=await c.query('DELETE FROM follows WHERE follower_id=$1 AND followed_id=$2 RETURNING followed_id',[follower.rows[0].id,target.rows[0].id]);if(changed.rowCount)await c.query('UPDATE users SET followers_count=GREATEST(0,followers_count+$2) WHERE id=$1',[target.rows[0].id,p.data.action==='add'?1:-1]);await c.query('INSERT INTO audit_logs(actor_id,action,target_user_id,details) VALUES($1,$2,$3,$4)',[req.user.id,'owner_follower_'+p.data.action,target.rows[0].id,JSON.stringify({followerId:follower.rows[0].id,changed:!!changed.rowCount})]);await c.query('COMMIT');res.json({changed:!!changed.rowCount,following:p.data.action==='add'});
  }catch(e){await c.query('ROLLBACK');throw e;}finally{c.release();}
}));
app.post('/api/owner/users/:id/adjust-followers',requireOwner,asyncRoute(async(req,res)=>{
  const p=z.object({delta:z.number().int().min(-1000000).max(1000000)}).safeParse(req.body);if(!p.success||p.data.delta===0)return res.status(400).json({error:'تغییر دنبال‌کننده نامعتبر است.'});
  const q=await query("UPDATE users SET followers_count=GREATEST(0,followers_count+$2) WHERE id=$1 AND role='user' RETURNING id,username,followers_count",[req.params.id,p.data.delta]);if(!q.rowCount)return res.status(404).json({error:'کاربر پیدا نشد.'});
  await audit(req.user.id,'followers_adjustment',req.params.id,{delta:p.data.delta});res.json({user:q.rows[0]});
}));
app.post('/api/owner/users/:id/rank',requireOwner,asyncRoute(async(req,res)=>{
  const p=z.object({rank:z.enum(ranks)}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'رتبه نامعتبر است.'});
  const q=await query("UPDATE users SET rank=$2 WHERE id=$1 AND role='user' RETURNING id,username,rank",[req.params.id,p.data.rank]);
  if(!q.rowCount)return res.status(404).json({error:'کاربر پیدا نشد.'});
  await audit(req.user.id,'rank_changed',q.rows[0].id,{rank:p.data.rank});res.json({user:q.rows[0]});
}));
app.post('/api/admin/support/:id/reply',requireAdmin,asyncRoute(async(req,res)=>{
  if(req.user.role==='admin' && req.user.admin_scope!=='support')return res.status(403).json({error:'این نقش مجوز پشتیبانی ندارد.'});
  const p=z.object({reply:z.string().min(2).max(5000),status:z.enum(['answered','closed']).default('answered')}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'پاسخ نامعتبر است.'});
  const q=await query('UPDATE support_tickets SET reply=$2,status=$3,replied_by=$4,replied_at=NOW() WHERE id=$1 RETURNING id,status,user_id',[req.params.id,p.data.reply,p.data.status,req.user.id]);
  if(!q.rowCount)return res.status(404).json({error:'درخواست پیدا نشد.'});
  await query('INSERT INTO support_messages(ticket_id,sender_id,message) VALUES($1,$2,$3)',[req.params.id,req.user.id,p.data.reply]);
  await audit(req.user.id,'support_replied',null,{ticketId:q.rows[0].id});res.json({ticket:q.rows[0]});
}));

// HLS reverse proxy: keeps the media service private while allowing the player to use /hls/*.
app.get('/hls/:file', asyncRoute(async (req, res) => {
  const file = String(req.params.file || '');
  if (!/^[a-zA-Z0-9_-]{1,100}\.(m3u8|ts)$/.test(file)) return res.status(404).end();
  const internal = (process.env.HLS_INTERNAL_URL || 'http://streamer:8080').replace(/\/$/, '');
  let upstream;
  try { upstream = await fetch(`${internal}/hls/${encodeURIComponent(file)}`, { signal: AbortSignal.timeout(5000) }); }
  catch { return res.status(503).send('Media service unavailable'); }
  if (!upstream.ok) return res.status(upstream.status === 404 ? 404 : 502).end();
  const type = file.endsWith('.m3u8') ? 'application/vnd.apple.mpegurl' : 'video/mp2t';
  let body = Buffer.from(await upstream.arrayBuffer());
  if (file.endsWith('.m3u8')) {
    let playlist = body.toString('utf8');
    // Normalize segment URLs to this same proxy so the RTMP container remains private.
    playlist = playlist.replace(/^([^#\r\n][^\r\n]*)$/gm, line => {
      const clean = line.trim();
      if (!clean || /^https?:\/\//i.test(clean) || clean.startsWith('/')) return clean;
      return `/hls/${encodeURIComponent(clean)}`;
    });
    body = Buffer.from(playlist);
  }
  res.set('Content-Type', type).set('Cache-Control', 'no-store').set('X-Content-Type-Options', 'nosniff').send(body);
}));

app.use('/api', (req,res)=>res.status(404).json({error:'مسیر API پیدا نشد.'}));
app.get('/live/:username', (req,res)=>res.sendFile(require('path').join(process.cwd(),'public','channel.html')));
app.get(['/live','/gaming','/music','/game-talk','/categories/:slug','/account','/creator/dashboard','/support'], (req,res)=>res.sendFile(require('path').join(process.cwd(),'public','index.html')));
app.get('/:username', (req,res,next)=>{
  if(['live','gaming','music','game-talk','categories','account','creator','support','styles.css','app.js','channel.html','channel.js'].includes(req.params.username)) return next();
  res.sendFile(require('path').join(process.cwd(),'public','channel.html'));
});
app.use((err,req,res,next)=>{
  if(res.headersSent)return next(err);
  if(err instanceof multer.MulterError)return res.status(400).json({error:err.code==='LIMIT_FILE_SIZE'?'حداکثر حجم هر فایل ۲۰ مگابایت است.':err.code==='LIMIT_FILE_COUNT'?'حداکثر ۴ فایل مجاز است.':'پیوست نامعتبر است.'});
  if(String(err.message||'').includes('فقط تصویر JPEG'))return res.status(400).json({error:err.message});
  console.error('Request error:',err.message);
  res.status(500).json({error:'خطای داخلی سرور. شناسه درخواست را برای پشتیبانی نگه دارید.'});
});

require('./init').init().then(()=>app.listen(PORT,()=>console.log(`ORB BIN listening on ${PORT}`))).catch(e=>{console.error('Startup failed:',e);process.exit(1);});
