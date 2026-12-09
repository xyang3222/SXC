require('dotenv').config();
const express=require('express'),http=require('http'),path=require('path'),crypto=require('crypto'),fs=require('fs');
const {Pool}=require('pg'); const bcrypt=require('bcryptjs'); const multer=require('multer'); const helmet=require('helmet'); const rateLimit=require('express-rate-limit'); const {Server}=require('socket.io'); const QRCode=require('qrcode');
const {fetchBongaCashModels,validateModelsUrl}=require('./providers/bongacash');
const app=express(),server=http.createServer(app),io=new Server(server);
app.set('trust proxy',process.env.TRUST_PROXY==='false'?false:1); app.use(helmet({contentSecurityPolicy:false})); app.use(express.json({limit:'14mb'}));
const pool=new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.PGSSLMODE==='disable'?false:{rejectUnauthorized:false},max:10});
const uploadDir=process.env.UPLOAD_DIR||'/app/data/uploads'; fs.mkdirSync(uploadDir,{recursive:true});
const upload=multer({storage:multer.diskStorage({destination:uploadDir,filename:(r,f,cb)=>cb(null,crypto.randomUUID()+path.extname(f.originalname).toLowerCase())}),limits:{fileSize:5*1024*1024},fileFilter:(r,f,cb)=>['image/jpeg','image/png','image/webp'].includes(f.mimetype)?cb(null,true):cb(new Error('Screenshot must be JPG, PNG or WEBP'))});
const NETS={'USDT-TRC20':['USDT','TRC-20'],'ETH-ERC20':['ETH','ERC-20'],'BNB-BEP20':['BNB','BEP-20'],'BTC':['BTC','Bitcoin']};
const sha=s=>crypto.createHash('sha256').update(s).digest('hex'); const ip=req=>String(req.headers['cf-connecting-ip']||req.ip||'').slice(0,80);
async function addMemberNotification(db,memberId,type,title,message,details={}){await db.query('INSERT INTO member_notifications(member_id,type,title,message,details) VALUES($1,$2,$3,$4,$5)',[memberId,type,title,message,details]);}
async function init(){await pool.query(`CREATE TABLE IF NOT EXISTS members(id BIGSERIAL PRIMARY KEY,uid TEXT UNIQUE NOT NULL,email TEXT UNIQUE NOT NULL,username TEXT NOT NULL,password_hash TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'active',registration_ip TEXT,created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS auth_sessions(token_hash TEXT PRIMARY KEY,member_id BIGINT NOT NULL REFERENCES members(id) ON DELETE CASCADE,expires_at TIMESTAMPTZ NOT NULL);
ALTER TABLE members ADD COLUMN IF NOT EXISTS display_name TEXT;
ALTER TABLE members ADD COLUMN IF NOT EXISTS avatar_key TEXT;
ALTER TABLE members ADD COLUMN IF NOT EXISTS invisible_mode_until TIMESTAMPTZ;
ALTER TABLE members ADD COLUMN IF NOT EXISTS totp_secret_enc TEXT;
ALTER TABLE members ADD COLUMN IF NOT EXISTS totp_enabled BOOLEAN NOT NULL DEFAULT false;
CREATE TABLE IF NOT EXISTS member_login_challenges(token_hash TEXT PRIMARY KEY,member_id BIGINT NOT NULL REFERENCES members(id) ON DELETE CASCADE,expires_at TIMESTAMPTZ NOT NULL,attempts INTEGER NOT NULL DEFAULT 0);
ALTER TABLE member_login_challenges ADD COLUMN IF NOT EXISTS attempts INTEGER NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS frontend_announcements(id BIGSERIAL PRIMARY KEY,title TEXT NOT NULL,message TEXT NOT NULL,images JSONB NOT NULL DEFAULT '[]',button_label TEXT,button_url TEXT,active BOOLEAN NOT NULL DEFAULT true,created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS admin_sessions(token_hash TEXT PRIMARY KEY,actor TEXT NOT NULL,expires_at TIMESTAMPTZ NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT now());
UPDATE auth_sessions SET expires_at=now()+interval '100 years';
CREATE TABLE IF NOT EXISTS payment_methods(network TEXT PRIMARY KEY,asset TEXT NOT NULL,address TEXT NOT NULL DEFAULT '',qr_path TEXT,qr_data BYTEA,qr_mime TEXT,enabled BOOLEAN NOT NULL DEFAULT false,updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
ALTER TABLE payment_methods ADD COLUMN IF NOT EXISTS qr_data BYTEA;
ALTER TABLE payment_methods ADD COLUMN IF NOT EXISTS qr_mime TEXT;
CREATE TABLE IF NOT EXISTS deposits(id BIGSERIAL PRIMARY KEY,order_no TEXT UNIQUE NOT NULL,member_id BIGINT NOT NULL REFERENCES members(id),amount NUMERIC(28,10) NOT NULL CHECK(amount>0),asset TEXT NOT NULL,network TEXT NOT NULL,txid TEXT NOT NULL,screenshot_path TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN('pending','approved','rejected')),submit_ip TEXT NOT NULL,submitted_at TIMESTAMPTZ NOT NULL DEFAULT now(),reviewed_by TEXT,reviewed_at TIMESTAMPTZ,rejection_reason TEXT,UNIQUE(network,txid));
CREATE TABLE IF NOT EXISTS wallets(member_id BIGINT PRIMARY KEY REFERENCES members(id),balance NUMERIC(28,10) NOT NULL DEFAULT 0 CHECK(balance>=0),updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS ledger(id BIGSERIAL PRIMARY KEY,member_id BIGINT NOT NULL REFERENCES members(id),deposit_id BIGINT REFERENCES deposits(id),type TEXT NOT NULL CHECK(type IN('deposit','admin_credit','admin_debit')),amount NUMERIC(28,10) NOT NULL CHECK(amount<>0),balance_before NUMERIC(28,10) NOT NULL,balance_after NUMERIC(28,10) NOT NULL,reason TEXT NOT NULL,actor TEXT NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT now(),idempotency_key TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS viewing_sessions(id TEXT PRIMARY KEY,member_id BIGINT NOT NULL REFERENCES members(id),provider TEXT NOT NULL,model_username TEXT NOT NULL,started_at TIMESTAMPTZ NOT NULL DEFAULT now(),free_until TIMESTAMPTZ NOT NULL,last_billed_at TIMESTAMPTZ NOT NULL,last_heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT now(),billed_minutes INTEGER NOT NULL DEFAULT 0,status TEXT NOT NULL DEFAULT 'active' CHECK(status IN('active','ended','insufficient')),ended_at TIMESTAMPTZ,ended_reason TEXT);
CREATE INDEX IF NOT EXISTS viewing_sessions_member_status_idx ON viewing_sessions(member_id,status);
CREATE UNIQUE INDEX IF NOT EXISTS viewing_sessions_one_active_per_member ON viewing_sessions(member_id) WHERE status='active';
CREATE TABLE IF NOT EXISTS admin_audit(id BIGSERIAL PRIMARY KEY,actor TEXT NOT NULL,action TEXT NOT NULL,target TEXT,details JSONB NOT NULL DEFAULT '{}',created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS support_contact(id INTEGER PRIMARY KEY DEFAULT 1 CHECK(id=1),enabled BOOLEAN NOT NULL DEFAULT false,contact_type TEXT NOT NULL DEFAULT 'telegram',display_label TEXT NOT NULL DEFAULT 'Contact Support',contact_value TEXT NOT NULL DEFAULT '',updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
INSERT INTO support_contact(id) VALUES(1) ON CONFLICT(id) DO NOTHING;
CREATE TABLE IF NOT EXISTS app_migrations(key TEXT PRIMARY KEY,applied_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS app_settings(key TEXT PRIMARY KEY,value JSONB NOT NULL,updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
 ALTER TABLE members ADD COLUMN IF NOT EXISTS last_login_at TIMESTAMPTZ;
 ALTER TABLE members ADD COLUMN IF NOT EXISTS last_login_ip TEXT;
 ALTER TABLE members ADD COLUMN IF NOT EXISTS last_login_user_agent TEXT;
 ALTER TABLE members ADD COLUMN IF NOT EXISTS referral_code TEXT;
 ALTER TABLE members ADD COLUMN IF NOT EXISTS referred_by_member_id BIGINT REFERENCES members(id) ON DELETE SET NULL;
 ALTER TABLE members ADD COLUMN IF NOT EXISTS referral_qualified_at TIMESTAMPTZ;
 ALTER TABLE members ADD COLUMN IF NOT EXISTS welcome_bonus_awarded_at TIMESTAMPTZ;
 ALTER TABLE members ADD COLUMN IF NOT EXISTS welcome_bonus_eligible BOOLEAN NOT NULL DEFAULT false;
 ALTER TABLE members ADD COLUMN IF NOT EXISTS vip_level TEXT NOT NULL DEFAULT 'none';
 ALTER TABLE members ADD COLUMN IF NOT EXISTS gold_member_since TIMESTAMPTZ;
 ALTER TABLE members ADD COLUMN IF NOT EXISTS private_access_unlocked_at TIMESTAMPTZ;
 UPDATE members SET referral_code='SCREF'||upper(substr(md5(uid),1,10)) WHERE referral_code IS NULL;
 CREATE UNIQUE INDEX IF NOT EXISTS members_referral_code_uidx ON members(referral_code);
 CREATE INDEX IF NOT EXISTS members_referred_by_idx ON members(referred_by_member_id);
 CREATE TABLE IF NOT EXISTS referral_commissions(id BIGSERIAL PRIMARY KEY,referrer_member_id BIGINT NOT NULL REFERENCES members(id) ON DELETE CASCADE,referred_member_id BIGINT NOT NULL REFERENCES members(id) ON DELETE CASCADE,deposit_id BIGINT NOT NULL UNIQUE REFERENCES deposits(id) ON DELETE CASCADE,amount NUMERIC(28,10) NOT NULL CHECK(amount>0),status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN('pending','claimed')),created_at TIMESTAMPTZ NOT NULL DEFAULT now(),claimed_at TIMESTAMPTZ);
 CREATE INDEX IF NOT EXISTS referral_commissions_referrer_status_idx ON referral_commissions(referrer_member_id,status,created_at DESC);
 UPDATE members m SET vip_level=CASE WHEN COALESCE((SELECT SUM(d.amount) FROM deposits d WHERE d.member_id=m.id AND d.status='approved'),0)>=1000 THEN 'gold_vip' WHEN COALESCE((SELECT SUM(d.amount) FROM deposits d WHERE d.member_id=m.id AND d.status='approved'),0)>=500 THEN 'private_access' WHEN COALESCE((SELECT SUM(d.amount) FROM deposits d WHERE d.member_id=m.id AND d.status='approved'),0)>=100 THEN 'standard_pass' ELSE 'none' END,gold_member_since=CASE WHEN COALESCE((SELECT SUM(d.amount) FROM deposits d WHERE d.member_id=m.id AND d.status='approved'),0)>=1000 THEN COALESCE(m.gold_member_since,now()) ELSE m.gold_member_since END WHERE m.vip_level='none';
 ALTER TABLE deposits ADD COLUMN IF NOT EXISTS frontend_remark TEXT;
 ALTER TABLE deposits ADD COLUMN IF NOT EXISTS backend_remark TEXT;
 UPDATE deposits SET frontend_remark=rejection_reason WHERE frontend_remark IS NULL AND rejection_reason IS NOT NULL;
 CREATE TABLE IF NOT EXISTS visitor_presence(visitor_id TEXT PRIMARY KEY,member_id BIGINT REFERENCES members(id) ON DELETE SET NULL,ip TEXT,user_agent TEXT NOT NULL DEFAULT '',first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now());
 CREATE INDEX IF NOT EXISTS visitor_presence_last_seen_idx ON visitor_presence(last_seen_at);
 CREATE TABLE IF NOT EXISTS member_activity_events(id BIGSERIAL PRIMARY KEY,member_id BIGINT REFERENCES members(id) ON DELETE SET NULL,uid TEXT NOT NULL,event_type TEXT NOT NULL,provider TEXT,model_username TEXT,room_id TEXT,ip TEXT,user_agent TEXT NOT NULL DEFAULT '',balance_before NUMERIC(28,10),balance_after NUMERIC(28,10),actor TEXT NOT NULL DEFAULT 'member',details JSONB NOT NULL DEFAULT '{}',created_at TIMESTAMPTZ NOT NULL DEFAULT now());
 CREATE INDEX IF NOT EXISTS member_activity_events_created_idx ON member_activity_events(created_at DESC);
 CREATE TABLE IF NOT EXISTS admin_notifications(id BIGSERIAL PRIMARY KEY,type TEXT NOT NULL,title TEXT NOT NULL,message TEXT NOT NULL,details JSONB NOT NULL DEFAULT '{}',created_at TIMESTAMPTZ NOT NULL DEFAULT now(),read_at TIMESTAMPTZ);
 CREATE INDEX IF NOT EXISTS admin_notifications_unread_idx ON admin_notifications(read_at,created_at DESC);
 CREATE TABLE IF NOT EXISTS member_notifications(id BIGSERIAL PRIMARY KEY,member_id BIGINT NOT NULL REFERENCES members(id) ON DELETE CASCADE,type TEXT NOT NULL,title TEXT NOT NULL,message TEXT NOT NULL,details JSONB NOT NULL DEFAULT '{}',created_at TIMESTAMPTZ NOT NULL DEFAULT now(),read_at TIMESTAMPTZ);
 CREATE INDEX IF NOT EXISTS member_notifications_member_unread_idx ON member_notifications(member_id,read_at,created_at DESC);

CREATE TABLE IF NOT EXISTS model_telegram_contacts(provider TEXT NOT NULL,model_username TEXT NOT NULL,telegram_username TEXT NOT NULL,updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),PRIMARY KEY(provider,model_username));
`);
 const savedBonga=await pool.query("SELECT value FROM app_settings WHERE key='bongacash_models_url'"); if(savedBonga.rowCount){const v=savedBonga.rows[0].value;bongaSavedUrl=String(typeof v==='string'?v:(v?.url||''));} const savedCb=await pool.query("SELECT value FROM app_settings WHERE key='chaturbate_api_url'"); if(savedCb.rowCount){const v=savedCb.rows[0].value;chaturbateSavedUrl=String(typeof v==='string'?v:(v?.url||''));} const savedCbEmbed=await pool.query("SELECT value FROM app_settings WHERE key='chaturbate_embed_template'"); if(savedCbEmbed.rowCount){const v=savedCbEmbed.rows[0].value;chaturbateSavedEmbedTemplate=String(typeof v==='string'?v:(v?.template||''));} const savedStrip=await pool.query("SELECT value FROM app_settings WHERE key='stripcash_models_config'"); if(savedStrip.rowCount){const v=savedStrip.rows[0].value;stripcashSavedConfig=typeof v==='string'?JSON.parse(v):v||{};} const migrationConn=await pool.connect(); try { await migrationConn.query('BEGIN'); const billingMigration=await migrationConn.query("SELECT key FROM app_migrations WHERE key='live-viewing-billing-v1'"); if(!billingMigration.rowCount){await migrationConn.query("ALTER TABLE ledger DROP CONSTRAINT IF EXISTS ledger_type_check");await migrationConn.query("ALTER TABLE ledger ADD CONSTRAINT ledger_type_check CHECK(type IN('deposit','admin_credit','admin_debit','viewing_charge','welcome_bonus','referral_commission'))");await migrationConn.query("INSERT INTO app_migrations(key) VALUES('live-viewing-billing-v1') ON CONFLICT DO NOTHING");} await migrationConn.query('COMMIT'); } catch(e) { await migrationConn.query('ROLLBACK').catch(()=>{}); throw e; } finally { migrationConn.release(); } const rewardsConn=await pool.connect();try{await rewardsConn.query('BEGIN');const rewardsMigration=await rewardsConn.query("INSERT INTO app_migrations(key) VALUES('member-rewards-v1') ON CONFLICT DO NOTHING RETURNING key");if(rewardsMigration.rowCount){await rewardsConn.query("ALTER TABLE ledger DROP CONSTRAINT IF EXISTS ledger_type_check");await rewardsConn.query("ALTER TABLE ledger ADD CONSTRAINT ledger_type_check CHECK(type IN('deposit','admin_credit','admin_debit','viewing_charge','welcome_bonus','referral_commission'))");}await rewardsConn.query('COMMIT')}catch(e){await rewardsConn.query('ROLLBACK').catch(()=>{});throw e}finally{rewardsConn.release()} const invisibleMigration=await pool.query("INSERT INTO app_migrations(key) VALUES('invisible-mode-member-notifications-v1') ON CONFLICT DO NOTHING RETURNING key"); if(invisibleMigration.rowCount){await pool.query('ALTER TABLE ledger DROP CONSTRAINT IF EXISTS ledger_type_check');await pool.query("ALTER TABLE ledger ADD CONSTRAINT ledger_type_check CHECK(type IN('deposit','admin_credit','admin_debit','viewing_charge','welcome_bonus','referral_commission','invisible_mode_purchase'))");} for(const [k,[a,n]] of Object.entries(NETS))await pool.query('INSERT INTO payment_methods(network,asset,address,enabled) VALUES($1,$2,$3,false) ON CONFLICT(network) DO NOTHING',[k,a,'']);
 // Migrate any QR files still present on the old persistent upload volume into PostgreSQL.
 const legacyQr=await pool.query('SELECT network,qr_path FROM payment_methods WHERE qr_data IS NULL AND qr_path LIKE $1',['/uploads/%']);
 for(const row of legacyQr.rows){try{const file=path.join(uploadDir,path.basename(row.qr_path));const data=fs.readFileSync(file);const ext=path.extname(file).toLowerCase();const mime=ext==='.jpg'||ext==='.jpeg'?'image/jpeg':ext==='.webp'?'image/webp':'image/png';await pool.query('UPDATE payment_methods SET qr_data=$1,qr_mime=$2 WHERE network=$3 AND qr_data IS NULL',[data,mime,row.network]);}catch(e){console.warn('Legacy payment QR migration skipped for '+row.network+': '+e.message)}}
 const migration=await pool.query("INSERT INTO app_migrations(key) VALUES('restore-configured-payment-networks-v1') ON CONFLICT DO NOTHING RETURNING key"); if(migration.rowCount)await pool.query("UPDATE payment_methods SET enabled=true,updated_at=now() WHERE length(trim(address))>0"); }
function sessionToken(req){
 const bearer=(req.get('authorization')||'').replace(/^Bearer\s+/i,'').trim();
 if(bearer)return bearer;
 const cookies=String(req.headers.cookie||'').split(';');
 for(const part of cookies){const i=part.indexOf('=');if(i<0)continue;if(part.slice(0,i).trim()==='sc_session')return decodeURIComponent(part.slice(i+1).trim());}
 return '';
}
function setSessionCookie(req,res,token){
 const secure=process.env.NODE_ENV==='production'||req.secure||req.get('x-forwarded-proto')==='https';
 res.setHeader('Set-Cookie',`sc_session=${encodeURIComponent(token)}; HttpOnly; Path=/; Max-Age=2147483647; Expires=${new Date(Date.now()+2147483647000).toUTCString()}; SameSite=Lax${secure?'; Secure':''}`);
}
function clearSessionCookie(req,res){
 const secure=process.env.NODE_ENV==='production'||req.secure||req.get('x-forwarded-proto')==='https';
 res.setHeader('Set-Cookie',`sc_session=; HttpOnly; Path=/; Max-Age=0; SameSite=Lax${secure?'; Secure':''}`);
}
function cookieValue(req,name){for(const part of String(req.headers.cookie||'').split(';')){const i=part.indexOf('=');if(i>0&&part.slice(0,i).trim()===name)return decodeURIComponent(part.slice(i+1).trim())}return ''}
function setAdminCookie(req,res,token){const secure=process.env.NODE_ENV==='production'||req.secure||req.get('x-forwarded-proto')==='https';res.setHeader('Set-Cookie',`sc_admin_session=${encodeURIComponent(token)}; HttpOnly; Path=/; Max-Age=2147483647; Expires=${new Date(Date.now()+2147483647000).toUTCString()}; SameSite=Strict${secure?'; Secure':''}`)}
function clearAdminCookie(req,res){const secure=process.env.NODE_ENV==='production'||req.secure||req.get('x-forwarded-proto')==='https';res.setHeader('Set-Cookie',`sc_admin_session=; HttpOnly; Path=/; Max-Age=0; SameSite=Strict${secure?'; Secure':''}`)}
function safeEqual(a,b){const x=Buffer.from(String(a)),y=Buffer.from(String(b));return x.length===y.length&&x.length>0&&crypto.timingSafeEqual(x,y)}
function base32Encode(buffer){const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';let bits='';for(const byte of buffer)bits+=byte.toString(2).padStart(8,'0');let out='';for(let i=0;i<bits.length;i+=5)out+=alphabet[parseInt(bits.slice(i,i+5).padEnd(5,'0'),2)];return out}
function totpSecret(){return base32Encode(crypto.randomBytes(20))}
function base32Decode(input){const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';let bits='';for(const ch of String(input||'').toUpperCase().replace(/=+$/,'')){const n=alphabet.indexOf(ch);if(n<0)throw new Error('Invalid authenticator secret');bits+=n.toString(2).padStart(5,'0')}const out=[];for(let i=0;i+8<=bits.length;i+=8)out.push(parseInt(bits.slice(i,i+8),2));return Buffer.from(out)}
function totpCode(secret,at=Date.now()){const counter=Math.floor(at/30000),buf=Buffer.alloc(8);buf.writeBigUInt64BE(BigInt(counter));const digest=crypto.createHmac('sha1',base32Decode(secret)).update(buf).digest(),off=digest[digest.length-1]&15;const num=(digest.readUInt32BE(off)&0x7fffffff)%1000000;return String(num).padStart(6,'0')}
function verifyTotp(secret,code){const value=String(code||'').replace(/\s/g,'');if(!/^\d{6}$/.test(value))return false;const now=Date.now();return [-1,0,1].some(step=>safeEqual(totpCode(secret,now+step*30000),value))}
function encryptTotpSecret(secret){const key=crypto.createHash('sha256').update(process.env.SESSION_ENCRYPTION_KEY||process.env.ADMIN_API_TOKEN||'sexchat-v149-local-key').digest();const iv=crypto.randomBytes(12),cipher=crypto.createCipheriv('aes-256-gcm',key,iv),data=Buffer.concat([cipher.update(secret,'utf8'),cipher.final()]);return [iv.toString('base64url'),cipher.getAuthTag().toString('base64url'),data.toString('base64url')].join('.')}
function decryptTotpSecret(value){const [iv,tag,data]=String(value||'').split('.');const key=crypto.createHash('sha256').update(process.env.SESSION_ENCRYPTION_KEY||process.env.ADMIN_API_TOKEN||'sexchat-v149-local-key').digest();const decipher=crypto.createDecipheriv('aes-256-gcm',key,Buffer.from(iv,'base64url'));decipher.setAuthTag(Buffer.from(tag,'base64url'));return Buffer.concat([decipher.update(Buffer.from(data,'base64url')),decipher.final()]).toString('utf8')}
async function auth(req,res,next){try{const token=sessionToken(req);if(!token)return res.status(401).json({error:'Please log in to continue'});const tokenHash=sha(token);const q=await pool.query('SELECT s.member_id,m.uid FROM auth_sessions s JOIN members m ON m.id=s.member_id WHERE s.token_hash=$1 AND s.expires_at>now() AND m.status=$2',[tokenHash,'active']);if(!q.rowCount)return res.status(401).json({error:'Session expired or account disabled. Please log in again.'});await pool.query("UPDATE members SET last_login_at=now(),last_login_ip=$1,last_login_user_agent=$2 WHERE id=$3 AND last_login_at IS NULL",[ip(req),String(req.get('user-agent')||'').slice(0,500),q.rows[0].member_id]);await pool.query("UPDATE auth_sessions SET expires_at=now()+interval '100 years' WHERE token_hash=$1",[tokenHash]);setSessionCookie(req,res,token);req.sessionHash=tokenHash;req.member={memberId:q.rows[0].member_id,uid:q.rows[0].uid};next()}catch(e){console.error('Member authentication failed:',e.message);res.status(503).json({error:'Authentication service unavailable'})}}
async function admin(req,res,next){try{const cookie=cookieValue(req,'sc_admin_session');if(cookie){const h=sha(cookie),q=await pool.query('SELECT actor FROM admin_sessions WHERE token_hash=$1 AND expires_at>now()',[h]);if(q.rowCount){req.adminSessionHash=h;req.adminActor=q.rows[0].actor;return next()}}const supplied=req.get('x-admin-token')||'';const expected=process.env.ADMIN_API_TOKEN||'';if(!expected||!safeEqual(supplied,expected))return res.status(401).json({error:'Admin authentication failed'});req.adminActor=process.env.ADMIN_ACTOR||'admin';next()}catch(e){console.error('Admin authentication failed:',e.message);res.status(503).json({error:'Admin authentication service unavailable'})}}
const limiter=rateLimit({windowMs:15*60*1000,limit:30,standardHeaders:true,legacyHeaders:false});
app.use('/uploads',express.static(uploadDir,{dotfiles:'deny',index:false})); app.use(express.static(path.join(__dirname,'public')));

 app.post('/api/visitor/heartbeat',async(req,res)=>{try{const visitorId=String(req.body?.visitorId||'');if(!/^[0-9a-f-]{36}$/i.test(visitorId))return res.status(400).json({error:'Invalid visitor session'});let memberId=null;const token=sessionToken(req);if(token){const m=await pool.query('SELECT member_id FROM auth_sessions WHERE token_hash=$1 AND expires_at>now()',[sha(token)]);if(m.rowCount)memberId=m.rows[0].member_id;}await pool.query(`INSERT INTO visitor_presence(visitor_id,member_id,ip,user_agent,first_seen_at,last_seen_at) VALUES($1,$2,$3,$4,now(),now()) ON CONFLICT(visitor_id) DO UPDATE SET member_id=COALESCE(EXCLUDED.member_id,visitor_presence.member_id),ip=EXCLUDED.ip,user_agent=EXCLUDED.user_agent,last_seen_at=now()`,[visitorId,memberId,ip(req),String(req.get('user-agent')||'').slice(0,500)]);res.json({ok:true})}catch(e){res.status(503).json({error:'Visitor heartbeat unavailable'})}});
 app.get('/health',async(req,res)=>{try{await pool.query('SELECT 1');res.json({ok:true,service:'SEX-CHAT',version:'7.0.0',database:'connected'})}catch(e){res.status(503).json({ok:false,database:'unavailable'})}});
app.post('/api/auth/register',limiter,async(req,res)=>{const c=await pool.connect();try{
 const email=String(req.body.email||'').trim().toLowerCase(),username=String(req.body.username||'').trim(),password=String(req.body.password||'');
 if(!/^\S+@\S+\.\S+$/.test(email))return res.status(400).json({error:'Please enter a valid email address.'});
 if(username.length<3||username.length>40)return res.status(400).json({error:'Username must contain 3–40 characters.'});
 if(password.length<12||password.length>200)return res.status(400).json({error:'Password must contain at least 12 characters.'});
 const uid='SC'+crypto.randomBytes(6).toString('hex').toUpperCase(),referralCode='SCREF'+crypto.randomBytes(5).toString('hex').toUpperCase(),hash=await bcrypt.hash(password,12);
 await c.query('BEGIN');
 const suppliedReferral=String(req.body.referralCode||'').trim().toUpperCase();const referrer=suppliedReferral?await c.query('SELECT id FROM members WHERE referral_code=$1 AND status=$2',[suppliedReferral,'active']):{rowCount:0,rows:[]};
 const q=await c.query('INSERT INTO members(uid,email,username,password_hash,registration_ip,last_login_at,last_login_ip,last_login_user_agent,referral_code,referred_by_member_id,welcome_bonus_eligible) VALUES($1,$2,$3,$4,$5,now(),$5,$6,$7,$8,true) RETURNING id,uid,email,username,referral_code',[uid,email,username,hash,ip(req),String(req.get('user-agent')||'').slice(0,500),referralCode,referrer.rows[0]?.id||null]);
 await c.query('INSERT INTO wallets(member_id) VALUES($1)',[q.rows[0].id]);
 const token=crypto.randomBytes(32).toString('base64url');
 await c.query(`INSERT INTO auth_sessions(token_hash,member_id,expires_at) VALUES($1,$2,now()+interval '100 years')`,[sha(token),q.rows[0].id]);
 await c.query('COMMIT');setSessionCookie(req,res,token);res.status(201).json({ok:true,member:{uid,email,username,referralCode:q.rows[0].referral_code},authenticated:true});
 }catch(e){await c.query('ROLLBACK').catch(()=>{});console.error('Registration failed:',e.message);if(e.code==='23505')return res.status(409).json({error:'This email is already registered. Please log in.'});res.status(500).json({error:'Could not create account. Please try again.'})}finally{c.release()}});
app.post('/api/auth/login',limiter,async(req,res)=>{try{
 const email=String(req.body.email||'').trim().toLowerCase(),password=String(req.body.password||''),challengeToken=String(req.body.challengeToken||''),totp=String(req.body.totp||'');
 if(!email||!password)return res.status(400).json({error:'Enter your email and password'});
 const q=await pool.query('SELECT id,uid,email,username,password_hash,status,totp_secret_enc,totp_enabled FROM members WHERE email=$1',[email]);
 if(!q.rowCount||q.rows[0].status!=='active'||!await bcrypt.compare(password,q.rows[0].password_hash))return res.status(401).json({error:'Email or password is incorrect'});
 const member=q.rows[0];
 if(member.totp_enabled){
   if(!challengeToken){const challenge=crypto.randomBytes(32).toString('base64url');await pool.query("INSERT INTO member_login_challenges(token_hash,member_id,expires_at) VALUES($1,$2,now()+interval '5 minutes') ON CONFLICT(token_hash) DO NOTHING",[sha(challenge),member.id]);return res.json({ok:true,requiresTwoFactor:true,challengeToken:challenge,message:'Enter the 6-digit code from your authenticator app.'})}
   const challenge=await pool.query('SELECT member_id,attempts FROM member_login_challenges WHERE token_hash=$1 AND expires_at>now()',[sha(challengeToken)]);
   if(!challenge.rowCount||Number(challenge.rows[0].member_id)!==Number(member.id)||Number(challenge.rows[0].attempts)>=5)return res.status(401).json({error:'Two-factor challenge expired. Please sign in again.'});
   let secret='';try{secret=decryptTotpSecret(member.totp_secret_enc)}catch(e){return res.status(503).json({error:'Two-factor security data could not be verified. Contact support.'})}
   if(!verifyTotp(secret,totp)){await pool.query('UPDATE member_login_challenges SET attempts=attempts+1 WHERE token_hash=$1',[sha(challengeToken)]);return res.status(401).json({error:'Authenticator code is incorrect.'})}
   await pool.query('DELETE FROM member_login_challenges WHERE token_hash=$1',[sha(challengeToken)]);
 }
 await pool.query('INSERT INTO wallets(member_id) VALUES($1) ON CONFLICT(member_id) DO NOTHING',[member.id]);
 await pool.query('UPDATE members SET last_login_at=now(),last_login_ip=$1,last_login_user_agent=$2 WHERE id=$3',[ip(req),String(req.get('user-agent')||'').slice(0,500),member.id]);
 const token=crypto.randomBytes(32).toString('base64url');await pool.query(`INSERT INTO auth_sessions(token_hash,member_id,expires_at) VALUES($1,$2,now()+interval '100 years')`,[sha(token),member.id]);
 setSessionCookie(req,res,token);res.json({ok:true,authenticated:true,member:{uid:member.uid,email:member.email,username:member.username}});
 }catch(e){console.error('Login failed:',e.message);res.status(503).json({error:'Login service temporarily unavailable'})}});
app.post('/api/auth/logout',auth,async(req,res)=>{try{await pool.query('DELETE FROM auth_sessions WHERE token_hash=$1',[req.sessionHash]);clearSessionCookie(req,res);res.json({ok:true})}catch(e){res.status(500).json({error:'Could not log out'})}});
app.get('/api/me',auth,async(req,res)=>{try{await pool.query("UPDATE members SET avatar_key='avatar-'||(floor(random()*6)+1)::int||'.webp' WHERE id=$1 AND (avatar_key IS NULL OR avatar_key NOT IN ('avatar-1.webp','avatar-2.webp','avatar-3.webp','avatar-4.webp','avatar-5.webp','avatar-6.webp'))",[req.member.memberId]);const q=await pool.query(`SELECT m.uid,m.email,m.username,m.display_name,m.avatar_key,m.referral_code,m.vip_level,m.gold_member_since,m.invisible_mode_until,w.balance,COALESCE((SELECT SUM(d.amount) FROM deposits d WHERE d.member_id=m.id AND d.status='approved'),0) AS total_approved_deposits FROM members m JOIN wallets w ON w.member_id=m.id WHERE m.id=$1`,[req.member.memberId]);if(!q.rowCount)return res.status(404).json({error:'Member not found'});res.set('Cache-Control','no-store');res.json({ok:true,member:q.rows[0]})}catch(e){console.error('Load member failed:',e.message);res.status(503).json({error:'Could not load member account'})}});
app.get('/api/me/security',auth,async(req,res)=>{try{const q=await pool.query('SELECT email,totp_enabled FROM members WHERE id=$1',[req.member.memberId]);if(!q.rowCount)return res.status(404).json({error:'Account not found'});res.set('Cache-Control','no-store');res.json({email:q.rows[0].email,emailStatus:'on-file',twoFactorEnabled:!!q.rows[0].totp_enabled})}catch(e){res.status(503).json({error:'Could not load security settings'})}});
app.post('/api/me/2fa/setup',auth,async(req,res)=>{try{const q=await pool.query('SELECT email,totp_enabled FROM members WHERE id=$1',[req.member.memberId]);if(!q.rowCount)return res.status(404).json({error:'Account not found'});if(q.rows[0].totp_enabled)return res.status(409).json({error:'Two-factor authentication is already enabled.'});const secret=totpSecret();const label=encodeURIComponent('SEX-CHAT:'+q.rows[0].email),issuer=encodeURIComponent('SEX-CHAT'),uri='otpauth://totp/'+label+'?secret='+secret+'&issuer='+issuer+'&algorithm=SHA1&digits=6&period=30';const qr=await QRCode.toDataURL(uri,{width:240,margin:2,dark:'#1c1024',light:'#ffffff'});await pool.query('UPDATE members SET totp_secret_enc=$1 WHERE id=$2',[encryptTotpSecret(secret),req.member.memberId]);res.json({ok:true,secret,otpauthUrl:uri,qrDataUrl:qr})}catch(e){console.error('2FA setup failed:',e.message);res.status(503).json({error:'Could not prepare authenticator setup'})}});
app.post('/api/me/2fa/enable',auth,async(req,res)=>{try{const q=await pool.query('SELECT totp_secret_enc,totp_enabled FROM members WHERE id=$1',[req.member.memberId]);if(!q.rowCount||!q.rows[0].totp_secret_enc)return res.status(400).json({error:'Start authenticator setup first.'});if(q.rows[0].totp_enabled)return res.status(409).json({error:'Two-factor authentication is already enabled.'});const secret=decryptTotpSecret(q.rows[0].totp_secret_enc);if(!verifyTotp(secret,req.body?.code))return res.status(400).json({error:'The authenticator code is incorrect. Check your phone and try again.'});await pool.query('UPDATE members SET totp_enabled=true WHERE id=$1',[req.member.memberId]);res.json({ok:true,enabled:true})}catch(e){res.status(503).json({error:'Could not enable two-factor authentication'})}});
app.post('/api/me/2fa/disable',auth,async(req,res)=>{try{const q=await pool.query('SELECT totp_secret_enc,totp_enabled FROM members WHERE id=$1',[req.member.memberId]);if(!q.rowCount||!q.rows[0].totp_enabled)return res.status(400).json({error:'Two-factor authentication is not enabled.'});if(!verifyTotp(decryptTotpSecret(q.rows[0].totp_secret_enc),req.body?.code))return res.status(400).json({error:'The authenticator code is incorrect.'});await pool.query('UPDATE members SET totp_enabled=false,totp_secret_enc=NULL WHERE id=$1',[req.member.memberId]);res.json({ok:true,enabled:false})}catch(e){res.status(503).json({error:'Could not disable two-factor authentication'})}});
app.patch('/api/me/profile',auth,async(req,res)=>{try{const displayName=String(req.body?.displayName||'').trim();const avatarKey=String(req.body?.avatarKey||'');if(displayName.length<2||displayName.length>24)return res.status(400).json({error:'Nickname must contain 2–24 characters.'});if(!/^avatar-[1-6]\.webp$/.test(avatarKey))return res.status(400).json({error:'Choose one of the six available avatars.'});const q=await pool.query('UPDATE members SET display_name=$1,avatar_key=$2 WHERE id=$3 RETURNING username,display_name,avatar_key',[displayName,avatarKey,req.member.memberId]);if(!q.rowCount)return res.status(404).json({error:'Member not found'});res.json({ok:true,profile:q.rows[0]})}catch(e){console.error('Update member profile failed:',e.message);res.status(503).json({error:'Could not save profile changes'})}});
const vipTierForTotal=total=>Number(total)>=1000?'gold_vip':Number(total)>=500?'private_access':Number(total)>=100?'standard_pass':'none';
app.get('/api/member/notifications',auth,async(req,res)=>{try{const q=await pool.query('SELECT id,type,title,message,details,created_at,read_at FROM member_notifications WHERE member_id=$1 ORDER BY id DESC LIMIT 60',[req.member.memberId]);res.set('Cache-Control','no-store');res.json({notifications:q.rows,unread:q.rows.filter(x=>!x.read_at).length})}catch(e){res.status(503).json({error:'Could not load notifications'})}});
app.post('/api/member/notifications/read',auth,async(req,res)=>{try{const id=String(req.body?.id||'');if(id)await pool.query('UPDATE member_notifications SET read_at=COALESCE(read_at,now()) WHERE id=$1 AND member_id=$2',[id,req.member.memberId]);else await pool.query('UPDATE member_notifications SET read_at=COALESCE(read_at,now()) WHERE member_id=$1 AND read_at IS NULL',[req.member.memberId]);res.json({ok:true})}catch(e){res.status(503).json({error:'Could not update notifications'})}});
app.post('/api/invisible-mode/purchase',auth,async(req,res)=>{const c=await pool.connect();try{await c.query('BEGIN');const m=await c.query('SELECT invisible_mode_until FROM members WHERE id=$1 FOR UPDATE',[req.member.memberId]);const current=m.rows[0]?.invisible_mode_until?new Date(m.rows[0].invisible_mode_until):null;const now=new Date();if(current&&current>now){const remainingDays=Math.max(1,Math.ceil((current.getTime()-now.getTime())/86400000));await c.query('COMMIT');return res.status(409).json({ok:false,active:true,invisibleModeUntil:current.toISOString(),remainingDays,error:'Invisible Mode is already active. You can renew after it expires.'});}const w=await c.query('SELECT balance FROM wallets WHERE member_id=$1 FOR UPDATE',[req.member.memberId]);const before=Number(w.rows[0]?.balance||0),price=5;if(before+1e-9<price)throw new Error('Your wallet needs at least $5.00 to purchase Invisible Mode.');const after=before-price;const nextUntil=new Date(now.getTime()+30*24*60*60*1000);await c.query('UPDATE wallets SET balance=$1,updated_at=now() WHERE member_id=$2',[after,req.member.memberId]);await c.query('UPDATE members SET invisible_mode_until=$1 WHERE id=$2',[nextUntil,req.member.memberId]);await c.query("INSERT INTO ledger(member_id,type,amount,balance_before,balance_after,reason,actor,idempotency_key) VALUES($1,'invisible_mode_purchase',$2,$3,$4,$5,'member',$6)",[req.member.memberId,-price,before,after,'Invisible Mode subscription · 30 days','invisible-mode:'+req.member.memberId+':'+crypto.randomUUID()]);await addMemberNotification(c,req.member.memberId,'invisible_mode','Invisible Mode activated','Your Invisible Mode subscription is active until '+nextUntil.toISOString()+'.',{expiresAt:nextUntil.toISOString(),amount:price});await c.query('COMMIT');res.json({ok:true,balance:after.toFixed(2),invisibleModeUntil:nextUntil.toISOString(),remainingDays:30,message:'Invisible Mode activated for 30 days.'})}catch(e){await c.query('ROLLBACK').catch(()=>{});res.status(400).json({error:e.message||'Could not purchase Invisible Mode'})}finally{c.release()}});
app.get('/api/rewards/me',auth,async(req,res)=>{try{const id=req.member.memberId;const [m,refTotals,refUsers]=await Promise.all([pool.query(`SELECT referral_code,vip_level,gold_member_since,private_access_unlocked_at,welcome_bonus_awarded_at,welcome_bonus_eligible,COALESCE((SELECT SUM(amount) FROM deposits WHERE member_id=$1 AND status='approved'),0) AS total_deposits FROM members WHERE id=$1`,[id]),pool.query(`SELECT COALESCE(SUM(amount) FILTER(WHERE status='pending'),0) AS pending,COALESCE(SUM(amount) FILTER(WHERE status='claimed'),0) AS claimed FROM referral_commissions WHERE referrer_member_id=$1`,[id]),pool.query(`SELECT m.uid,m.username,m.display_name,m.created_at,m.referral_qualified_at,COALESCE(SUM(rc.amount),0) AS commission_earned FROM members m LEFT JOIN referral_commissions rc ON rc.referred_member_id=m.id WHERE m.referred_by_member_id=$1 GROUP BY m.id ORDER BY m.created_at DESC LIMIT 100`,[id])]);const base=process.env.PUBLIC_BASE_URL||`${req.protocol}://${req.get('host')}`;res.set('Cache-Control','no-store');res.json({ok:true,referralCode:m.rows[0].referral_code,referralLink:`${base.replace(/\/$/,'')}/?ref=${encodeURIComponent(m.rows[0].referral_code)}`,pendingCommission:refTotals.rows[0].pending,claimedCommission:refTotals.rows[0].claimed,referredUsers:refUsers.rows,vipLevel:(['none','standard_pass','private_access','gold_vip'].indexOf(m.rows[0].vip_level)>['none','standard_pass','private_access','gold_vip'].indexOf(vipTierForTotal(m.rows[0].total_deposits))?m.rows[0].vip_level:vipTierForTotal(m.rows[0].total_deposits)),goldMemberSince:m.rows[0].gold_member_since,privateAccessUnlockedAt:m.rows[0].private_access_unlocked_at,totalApprovedDeposits:m.rows[0].total_deposits,welcomeBonusEligible:!!m.rows[0].welcome_bonus_eligible&&!m.rows[0].welcome_bonus_awarded_at});}catch(e){console.error('Load member rewards failed:',e.message);res.status(503).json({error:'Could not load member rewards'})}});
app.post('/api/referrals/claim',auth,async(req,res)=>{const c=await pool.connect();try{await c.query('BEGIN');const rows=await c.query("SELECT id,amount FROM referral_commissions WHERE referrer_member_id=$1 AND status='pending' ORDER BY id FOR UPDATE",[req.member.memberId]);const total=rows.rows.reduce((sum,x)=>sum+Number(x.amount),0);if(total<=0)throw new Error('There is no referral commission available to claim.');const w=await c.query('SELECT balance FROM wallets WHERE member_id=$1 FOR UPDATE',[req.member.memberId]);const before=Number(w.rows[0].balance),after=before+total;await c.query('UPDATE wallets SET balance=$1,updated_at=now() WHERE member_id=$2',[after,req.member.memberId]);const ledger=await c.query("INSERT INTO ledger(member_id,type,amount,balance_before,balance_after,reason,actor,idempotency_key) VALUES($1,'referral_commission',$2,$3,$4,$5,'system',$6) RETURNING id",[req.member.memberId,total,before,after,'Claimed referral commission',`referral-claim:${req.member.memberId}:${crypto.randomUUID()}`]);await c.query("UPDATE referral_commissions SET status='claimed',claimed_at=now() WHERE id=ANY($1::bigint[])",[rows.rows.map(x=>x.id)]);await addMemberNotification(c,req.member.memberId,'commission_claimed','Referral commission claimed','Your '+total.toFixed(2)+' USD referral commission has been added to your wallet.',{amount:total,balance:after});await c.query('COMMIT');res.json({ok:true,claimed:total,balance:after,ledgerId:ledger.rows[0].id});}catch(e){await c.query('ROLLBACK').catch(()=>{});res.status(400).json({error:e.message||'Could not claim commission'});}finally{c.release()}});
app.post('/api/vip/activate',auth,async(req,res)=>{const c=await pool.connect();try{await c.query('BEGIN');const m=await c.query('SELECT vip_level,gold_member_since,private_access_unlocked_at FROM members WHERE id=$1 FOR UPDATE',[req.member.memberId]);const total=await c.query("SELECT COALESCE(SUM(amount),0) AS total FROM deposits WHERE member_id=$1 AND status='approved'",[req.member.memberId]);const calculated=vipTierForTotal(total.rows[0].total);const current=m.rows[0].vip_level||'none';const rank={none:0,standard_pass:1,private_access:2,gold_vip:3};const requested=String(req.body?.tier||'');const minimum={standard_pass:100,private_access:500,gold_vip:1000}[requested];if(!minimum)throw new Error('Choose a valid membership tier.');if(Number(total.rows[0].total)<minimum)throw new Error(`This tier requires at least $${minimum.toLocaleString('en-US')} in cumulative approved deposits. Your current total is $${Number(total.rows[0].total).toFixed(2)}.`);const next=(rank[current]||0)>(rank[calculated]||0)?current:calculated;await c.query("UPDATE members SET vip_level=$1,gold_member_since=CASE WHEN $1='gold_vip' THEN COALESCE(gold_member_since,now()) ELSE gold_member_since END,private_access_unlocked_at=CASE WHEN $3 IN ('private_access','gold_vip') THEN COALESCE(private_access_unlocked_at,now()) ELSE private_access_unlocked_at END WHERE id=$2",[next,req.member.memberId,requested]);await c.query('COMMIT');res.json({ok:true,vipLevel:next,totalApprovedDeposits:total.rows[0].total,goldMemberSince:m.rows[0].gold_member_since});}catch(e){await c.query('ROLLBACK').catch(()=>{});res.status(400).json({error:e.message||'Could not activate membership'});}finally{c.release()}});
let marketRateCache={updatedAt:0,rates:null};
app.get('/api/market-rates',async(req,res)=>{
 try{
  const fresh=Date.now()-marketRateCache.updatedAt<30000&&marketRateCache.rates;
  if(!fresh){
   const response=await fetch('https://api.coingecko.com/api/v3/simple/price?ids=bitcoin,ethereum,binancecoin,tether&vs_currencies=usd',{headers:{Accept:'application/json'},signal:AbortSignal.timeout(8000)});
   if(!response.ok)throw new Error('Market rate provider returned HTTP '+response.status);
   const data=await response.json();
   const rates={BTC:Number(data.bitcoin?.usd),ETH:Number(data.ethereum?.usd),BNB:Number(data.binancecoin?.usd),USDT:Number(data.tether?.usd)};
   if(Object.values(rates).some(v=>!Number.isFinite(v)||v<=0))throw new Error('Market rate response is incomplete');
   marketRateCache={updatedAt:Date.now(),rates};
  }
  res.set('Cache-Control','no-store');res.json({rates:marketRateCache.rates,updatedAt:new Date(marketRateCache.updatedAt).toISOString(),source:'CoinGecko'});
 }catch(e){console.error('Market rates unavailable:',e.message);if(marketRateCache.rates)return res.json({rates:marketRateCache.rates,updatedAt:new Date(marketRateCache.updatedAt).toISOString(),source:'CoinGecko',stale:true});res.status(503).json({error:'Live cryptocurrency rates are temporarily unavailable. Please try again.'})}
});
app.get('/api/deposits/networks',async(req,res)=>{try{const q=await pool.query("SELECT network,asset,address,CASE WHEN qr_data IS NOT NULL THEN 'data:'||COALESCE(qr_mime,'image/png')||';base64,'||replace(encode(qr_data,'base64'),E'\n','') ELSE qr_path END AS qr_path,enabled FROM payment_methods WHERE enabled=true AND length(trim(address))>0 ORDER BY CASE network WHEN 'USDT-TRC20' THEN 1 WHEN 'ETH-ERC20' THEN 2 WHEN 'BNB-BEP20' THEN 3 WHEN 'BTC' THEN 4 ELSE 5 END");res.json({networks:q.rows})}catch(e){console.error('Load deposit networks failed:',e.message);res.status(503).json({error:'Could not load payment networks'})}});
app.post('/api/deposits',auth,upload.single('screenshot'),async(req,res)=>{const c=await pool.connect();let committed=false;try{const network=String(req.body.network||''),txid=String(req.body.txid||'').trim(),amount=String(req.body.amount||'');if(!NETS[network]||!/^\d+(\.\d{1,10})?$/.test(amount)||Number(amount)<=0||!txid||txid.length<12||!req.file)throw new Error('Provide a valid amount, supported network, TxID and payment screenshot');const [asset]=NETS[network];const order='DEP-'+new Date().toISOString().slice(0,10).replace(/-/g,'')+'-'+crypto.randomBytes(4).toString('hex').toUpperCase();await c.query('BEGIN');const pm=await c.query('SELECT enabled FROM payment_methods WHERE network=$1',[network]);if(!pm.rows[0]?.enabled)throw new Error('This deposit network is currently disabled');const q=await c.query(`INSERT INTO deposits(order_no,member_id,amount,asset,network,txid,screenshot_path,submit_ip) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *`,[order,req.member.memberId,amount,asset,network,txid,'/uploads/'+req.file.filename,ip(req)]);await c.query('INSERT INTO admin_notifications(type,title,message,details) VALUES($1,$2,$3,$4)', ['deposit','New deposit order',req.member.uid+' submitted '+amount+' '+asset+' via '+network,{orderNo:order,uid:req.member.uid,amount,asset,network,txid}]);await addMemberNotification(c,req.member.memberId,'deposit_submitted','Deposit submitted','Your deposit order '+order+' for '+amount+' '+asset+' is awaiting review.',{orderNo:order,amount,asset,network,status:'pending'});await c.query('COMMIT');committed=true;await notifyTelegram(q.rows[0],req.member.uid);res.status(201).json({ok:true,order:q.rows[0],message:'Deposit proof submitted. Your wallet will be credited after admin verification.'})}catch(e){await c.query('ROLLBACK').catch(()=>{});if(req.file&&!committed){try{fs.unlinkSync(path.join(uploadDir,req.file.filename))}catch{}}console.error('Deposit submission failed:',e.message);res.status(e.code==='23505'?409:400).json({error:e.code==='23505'?'This transaction ID has already been submitted.':(e.message||'Deposit submission failed')})}finally{c.release()}});
async function notifyTelegram(d,uid){const token=process.env.TELEGRAM_BOT_TOKEN;if(!token)return;const targets=[process.env.TELEGRAM_GROUP_CHAT_ID,process.env.TELEGRAM_ADMIN_CHAT_ID].filter(Boolean);const text=`SEX-CHAT NEW DEPOSIT\nOrder: ${d.order_no}\nUID: ${uid}\nAmount: ${d.amount} ${d.asset}\nNetwork: ${d.network}\nTxID: ${d.txid}\nIP: ${d.submit_ip}\nTime: ${d.submitted_at}\nStatus: PENDING`;for(const chat_id of targets){try{const url=`https://api.telegram.org/bot${token}/sendPhoto`;const form=new FormData();form.append('chat_id',chat_id);form.append('caption',text);const filename=d.screenshot_path.split('/').pop();form.append('photo',new Blob([fs.readFileSync(path.join(uploadDir,filename))],{type:'image/jpeg'}),filename);await fetch(url,{method:'POST',body:form})}catch(e){console.error('Telegram notification failed',e.message)}}}
app.get('/api/deposits/mine',auth,async(req,res)=>{const q=await pool.query('SELECT order_no,amount,asset,network,txid,status,submit_ip,submitted_at,reviewed_at,COALESCE(frontend_remark,rejection_reason) AS rejection_reason,frontend_remark FROM deposits WHERE member_id=$1 ORDER BY id DESC LIMIT 100',[req.member.memberId]);res.json({orders:q.rows})});
app.get('/api/wallet',auth,async(req,res)=>{const w=await pool.query('SELECT balance FROM wallets WHERE member_id=$1',[req.member.memberId]);const l=await pool.query('SELECT type,amount,balance_before,balance_after,reason,created_at FROM ledger WHERE member_id=$1 ORDER BY id DESC LIMIT 200',[req.member.memberId]);res.json({balance:w.rows[0]?.balance||'0',ledger:l.rows})});
app.post('/api/admin/session',limiter,async(req,res)=>{try{const supplied=String(req.get('x-admin-token')||req.body?.token||''),expected=process.env.ADMIN_API_TOKEN||'';if(!expected||!safeEqual(supplied,expected))return res.status(401).json({error:'Admin API token is incorrect'});const token=crypto.randomBytes(48).toString('base64url'),actor=process.env.ADMIN_ACTOR||'admin';await pool.query("INSERT INTO admin_sessions(token_hash,actor,expires_at) VALUES($1,$2,now()+interval '100 years')",[sha(token),actor]);setAdminCookie(req,res,token);res.json({ok:true,authenticated:true,actor})}catch(e){console.error('Admin session creation failed:',e.message);res.status(503).json({error:'Could not create admin session'})}});
app.get('/api/admin/session',admin,(req,res)=>res.json({ok:true,authenticated:true,actor:req.adminActor}));
app.delete('/api/admin/session',async(req,res)=>{try{const token=cookieValue(req,'sc_admin_session');if(token)await pool.query('DELETE FROM admin_sessions WHERE token_hash=$1',[sha(token)]);clearAdminCookie(req,res);res.json({ok:true})}catch(e){res.status(500).json({error:'Could not end admin session'})}});
app.get('/api/admin/deposits',admin,async(req,res)=>{try{const status=['all','pending','approved','rejected'].includes(String(req.query.status||'pending'))?String(req.query.status||'pending'):'pending';const term=String(req.query.q||'').trim().slice(0,120),asset=String(req.query.asset||'').trim().slice(0,20).toUpperCase(),account=String(req.query.account||'').trim().slice(0,120);const q=await pool.query(`SELECT d.*,m.uid,m.email,m.username,COALESCE((SELECT SUM(l.amount) FROM ledger l WHERE l.deposit_id=d.id AND l.type='welcome_bonus'),0) AS bonus_amount,CASE WHEN EXISTS(SELECT 1 FROM ledger l WHERE l.deposit_id=d.id AND l.type='welcome_bonus') THEN 'Welcome Rewards' ELSE '—' END AS promotion_name FROM deposits d JOIN members m ON m.id=d.member_id WHERE ($1='all' OR d.status=$1) AND ($2='' OR d.order_no ILIKE '%'||$2||'%' OR m.uid ILIKE '%'||$2||'%') AND ($3='' OR UPPER(d.asset)=$3) AND ($4='' OR m.username ILIKE '%'||$4||'%' OR m.email ILIKE '%'||$4||'%') ORDER BY d.submitted_at DESC LIMIT 500`,[status,term,asset,account]);res.json({orders:q.rows})}catch(e){console.error('Admin deposit search failed:',e.message);res.status(503).json({error:'Could not search deposit orders'})}});
app.post('/api/admin/deposits/:id/review',admin,async(req,res)=>{const decision=req.body.decision,frontendRemark=String(req.body.frontendRemark??req.body.reason??'').trim().slice(0,500),backendRemark=String(req.body.backendRemark||'').trim().slice(0,1000);if(!['approve','reject'].includes(decision)||decision==='reject'&&!frontendRemark)return res.status(400).json({error:'Choose approve or reject; a member-visible rejection remark is required'});const c=await pool.connect();try{await c.query('BEGIN');const q=await c.query('SELECT * FROM deposits WHERE id=$1 FOR UPDATE',[req.params.id]);if(!q.rowCount)throw new Error('Order not found');const d=q.rows[0];if(d.status!=='pending')throw new Error('Order has already been reviewed');if(decision==='approve'){const member=await c.query('SELECT referred_by_member_id,referral_qualified_at,welcome_bonus_awarded_at,vip_level,gold_member_since FROM members WHERE id=$1 FOR UPDATE',[d.member_id]);if(!member.rowCount)throw new Error('Member not found');const w=await c.query('SELECT balance FROM wallets WHERE member_id=$1 FOR UPDATE',[d.member_id]);const before=Number(w.rows[0].balance),amount=Number(d.amount),after=before+amount;await c.query('UPDATE wallets SET balance=$1,updated_at=now() WHERE member_id=$2',[after,d.member_id]);await c.query(`INSERT INTO ledger(member_id,deposit_id,type,amount,balance_before,balance_after,reason,actor,idempotency_key) VALUES($1,$2,'deposit',$3,$4,$5,$6,$7,$8)`,[d.member_id,d.id,amount,before,after,'Manually approved deposit '+d.order_no,req.adminActor,'deposit:'+d.id]);await c.query(`UPDATE deposits SET status='approved',reviewed_by=$1,reviewed_at=now(),frontend_remark=NULLIF($2,''),backend_remark=NULLIF($3,'') WHERE id=$4`,[req.adminActor,frontendRemark,backendRemark,d.id]);await addMemberNotification(c,d.member_id,'deposit_approved','Deposit approved','Your deposit '+d.order_no+' has been approved. '+amount.toFixed(2)+' USD was added to your wallet.',{orderNo:d.order_no,amount,asset:d.asset,balance:after});
 // One-time new-member bonus: only the first approved deposit of at least $100 can trigger it.
 const firstApproved=await c.query("SELECT COUNT(*)::int AS n FROM deposits WHERE member_id=$1 AND status='approved'",[d.member_id]);if(Number(firstApproved.rows[0].n)===1&&amount>=100&&!member.rows[0].welcome_bonus_awarded_at){const bonus=20;const bonusBefore=after,bonusAfter=bonusBefore+bonus;await c.query('UPDATE wallets SET balance=$1,updated_at=now() WHERE member_id=$2',[bonusAfter,d.member_id]);await c.query("INSERT INTO ledger(member_id,deposit_id,type,amount,balance_before,balance_after,reason,actor,idempotency_key) VALUES($1,$2,'welcome_bonus',$3,$4,$5,$6,'system',$7)",[d.member_id,d.id,bonus,bonusBefore,bonusAfter,'One-time $20 new-member welcome bonus','welcome-bonus:'+d.member_id]);await c.query('UPDATE members SET welcome_bonus_awarded_at=now(),welcome_bonus_eligible=false WHERE id=$1',[d.member_id]);await addMemberNotification(c,d.member_id,'welcome_bonus','New-member bonus credited','Your one-time $20.00 welcome bonus has been added to your wallet.',{amount:bonus,balance:bonusAfter,orderNo:d.order_no});}
 // Create 5% lifetime commission as claimable funds. It is not added to the referrer's wallet until they claim it.
 const referrerId=member.rows[0].referred_by_member_id,alreadyReferralQualified=!!member.rows[0].referral_qualified_at;if(referrerId&&(alreadyReferralQualified||amount>=100)){if(!alreadyReferralQualified)await c.query('UPDATE members SET referral_qualified_at=COALESCE(referral_qualified_at,now()) WHERE id=$1',[d.member_id]);const commission=await c.query("INSERT INTO referral_commissions(referrer_member_id,referred_member_id,deposit_id,amount) VALUES($1,$2,$3,ROUND($4::numeric*0.05,2)) ON CONFLICT(deposit_id) DO NOTHING RETURNING amount",[referrerId,d.member_id,d.id,amount]);if(commission.rowCount){await c.query('INSERT INTO admin_notifications(type,title,message,details) VALUES($1,$2,$3,$4)',['referral','Referral commission earned','A referred member generated claimable commission.',{referrerMemberId:referrerId,referredMemberId:d.member_id,depositId:d.id,amount:commission.rows[0].amount}]);await addMemberNotification(c,referrerId,'commission_earned','Referral commission earned','You earned '+Number(commission.rows[0].amount).toFixed(2)+' USD in pending referral commission. Claim it from your referral dashboard.',{amount:commission.rows[0].amount,referredMemberId:d.member_id,depositId:d.id,status:'pending'});}}
 // VIP tier is derived only from approved deposits; Gold is permanent once earned.
 const totals=await c.query("SELECT COALESCE(SUM(amount),0) AS total FROM deposits WHERE member_id=$1 AND status='approved'",[d.member_id]);const computed=vipTierForTotal(totals.rows[0].total),rank={none:0,standard_pass:1,private_access:2,gold_vip:3},oldLevel=member.rows[0].vip_level||'none',nextLevel=(rank[oldLevel]||0)>(rank[computed]||0)?oldLevel:computed;await c.query("UPDATE members SET vip_level=$1,gold_member_since=CASE WHEN $1='gold_vip' THEN COALESCE(gold_member_since,now()) ELSE gold_member_since END WHERE id=$2",[nextLevel,d.member_id]);
 }else {await c.query(`UPDATE deposits SET status='rejected',reviewed_by=$1,reviewed_at=now(),rejection_reason=$2,frontend_remark=$2,backend_remark=$3 WHERE id=$4`,[req.adminActor,frontendRemark,backendRemark,d.id]);await addMemberNotification(c,d.member_id,'deposit_rejected','Deposit needs attention','Your deposit '+d.order_no+' was not approved. Please review the note in your deposit history.',{orderNo:d.order_no,remark:frontendRemark});}await c.query('INSERT INTO admin_audit(actor,action,target,details) VALUES($1,$2,$3,$4)',[req.adminActor,'deposit_'+decision,d.order_no,{frontendRemark:decision==='reject'?frontendRemark:frontendRemark,backendRemark,reason:frontendRemark}]);await c.query('INSERT INTO admin_notifications(type,title,message,details) VALUES($1,$2,$3,$4)',['wallet','Deposit '+decision,d.order_no+' was '+decision+' by '+req.adminActor,{orderNo:d.order_no,uid:d.member_id,decision}]);await c.query('COMMIT');res.json({ok:true,status:decision==='approve'?'approved':'rejected'})}catch(e){await c.query('ROLLBACK');console.error('Deposit review failed:',e.message);res.status(400).json({error:e.message})}finally{c.release()}});
app.post('/api/admin/wallet-adjustment',admin,async(req,res)=>{const uid=String(req.body.uid||''),amount=Number(req.body.amount),direction=req.body.direction,reason=String(req.body.reason||'').trim();if(!uid||!Number.isFinite(amount)||amount<=0||!['credit','debit'].includes(direction)||reason.length<5)return res.status(400).json({error:'UID, positive amount, direction and reason (5+ chars) required'});const c=await pool.connect();try{await c.query('BEGIN');const m=await c.query('SELECT id,uid FROM members WHERE uid=$1 OR lower(email)=lower($1) ORDER BY CASE WHEN uid=$1 THEN 0 ELSE 1 END LIMIT 1 FOR UPDATE',[uid]);if(!m.rowCount)throw new Error('Member not found. Enter the exact member UID or registered email.');const w=await c.query('SELECT balance FROM wallets WHERE member_id=$1 FOR UPDATE',[m.rows[0].id]);const before=Number(w.rows[0].balance),delta=direction==='credit'?amount:-amount,after=before+delta;if(after<0)throw new Error('Insufficient wallet balance');await c.query('UPDATE wallets SET balance=$1,updated_at=now() WHERE member_id=$2',[after,m.rows[0].id]);await c.query(`INSERT INTO ledger(member_id,type,amount,balance_before,balance_after,reason,actor,idempotency_key) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,[m.rows[0].id,direction==='credit'?'admin_credit':'admin_debit',delta,before,after,reason,req.adminActor,crypto.randomUUID()]);await c.query('INSERT INTO admin_audit(actor,action,target,details) VALUES($1,$2,$3,$4)',[req.adminActor,'wallet_'+direction,m.rows[0].uid,{amount,reason,before,after}]);await c.query('INSERT INTO admin_notifications(type,title,message,details) VALUES($1,$2,$3,$4)',['wallet','Wallet balance adjusted',m.rows[0].uid+' wallet '+direction+' '+amount+' USD by '+req.adminActor,{uid:m.rows[0].uid,amount,direction,before,after,reason,actor:req.adminActor}]);await addMemberNotification(c,m.rows[0].id,direction==='credit'?'wallet_credit':'wallet_debit','Wallet '+(direction==='credit'?'credited':'adjusted'),'Your wallet was '+(direction==='credit'?'credited with ':'adjusted by ')+amount.toFixed(2)+' USD. Reason: '+reason,{amount,direction,before,after,reason});await c.query('COMMIT');res.json({ok:true,balance:after})}catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message})}finally{c.release()}});
app.get('/api/admin/wallet-ledger',admin,async(req,res)=>{const requestedPage=Number.parseInt(req.query.page,10)||1;const page=Math.max(1,requestedPage);const pageSize=20;const count=await pool.query('SELECT COUNT(*)::int AS total FROM ledger');const total=Number(count.rows[0]?.total||0);const totalPages=Math.max(1,Math.ceil(total/pageSize));const safePage=Math.min(page,totalPages);const offset=(safePage-1)*pageSize;const q=await pool.query(`SELECT l.*,m.uid FROM ledger l JOIN members m ON m.id=l.member_id ORDER BY l.id DESC LIMIT $1 OFFSET $2`,[pageSize,offset]);res.json({entries:q.rows,page:safePage,pageSize,total,totalPages})});
// Compatibility API used by the Crypto Addresses admin page (including QR previews).
// QR image bytes are stored in PostgreSQL so Railway redeploys cannot erase them.
app.get('/api/admin/payment-addresses',admin,async(req,res)=>{
 const q=await pool.query('SELECT network,address,qr_path,qr_data,qr_mime,enabled FROM payment_methods ORDER BY network');
 const addresses={},qrCodes={},enabled={};
 for(const row of q.rows){
  addresses[row.network]=row.address||'';enabled[row.network]=!!row.enabled;
  if(row.qr_data){const mime=row.qr_mime||'image/png';qrCodes[row.network]=`data:${mime};base64,${Buffer.from(row.qr_data).toString('base64')}`;}
  else if(row.qr_path&&row.qr_path.startsWith('/uploads/')){
   const file=path.join(uploadDir,path.basename(row.qr_path));
   try{const data=fs.readFileSync(file);const ext=path.extname(file).toLowerCase();const mime=ext==='.jpg'||ext==='.jpeg'?'image/jpeg':ext==='.webp'?'image/webp':'image/png';qrCodes[row.network]=`data:${mime};base64,${data.toString('base64')}`;}catch{}
  }
 }
 res.json({addresses,qrCodes,enabled});
});
app.post('/api/admin/payment-addresses',admin,async(req,res)=>{
 const addresses=req.body.addresses&&typeof req.body.addresses==='object'?req.body.addresses:{};
 const qrCodes=req.body.qrCodes&&typeof req.body.qrCodes==='object'?req.body.qrCodes:{};
 const enabled=req.body.enabled&&typeof req.body.enabled==='object'?req.body.enabled:{};
 const c=await pool.connect();
 try{
  await c.query('BEGIN');
  for(const network of Object.keys(NETS)){
   const address=String(addresses[network]??'').trim();
   if(address.length>200)throw new Error('Address is too long for '+network);
   let qrData=null,qrMime=null;
   const dataUrl=qrCodes[network];
   if(dataUrl){
    if(typeof dataUrl!=='string')throw new Error('Invalid QR image for '+network);
    const m=dataUrl.match(/^data:image\/(png|jpeg|webp);base64,([A-Za-z0-9+/=]+)$/);
    if(!m)throw new Error('QR image must be PNG, JPG or WEBP for '+network);
    qrData=Buffer.from(m[2],'base64');qrMime='image/'+m[1];
    if(!qrData.length||qrData.length>1024*1024)throw new Error('QR image exceeds 1 MB for '+network);
   }
   const isEnabled=Object.prototype.hasOwnProperty.call(enabled,network)?!!enabled[network]:address.length>0;
   if(isEnabled&&!address)throw new Error('Enter a deposit address before enabling '+network);
   if(qrData)await c.query('UPDATE payment_methods SET address=$1,qr_data=$2,qr_mime=$3,qr_path=NULL,enabled=$4,updated_at=now() WHERE network=$5',[address,qrData,qrMime,isEnabled,network]);
   else await c.query('UPDATE payment_methods SET address=$1,enabled=$2,updated_at=now() WHERE network=$3',[address,isEnabled,network]);
  }
  await c.query('INSERT INTO admin_audit(actor,action,target,details) VALUES($1,$2,$3,$4)',[req.adminActor,'payment_addresses_update','all_networks',{networks:Object.keys(NETS)}]);
  await c.query('COMMIT');res.json({ok:true,message:'Addresses and QR configuration saved permanently'});
 }catch(e){await c.query('ROLLBACK');res.status(400).json({error:e.message});}
 finally{c.release();}
});
app.get('/api/admin/payment-methods',admin,async(req,res)=>{const q=await pool.query('SELECT * FROM payment_methods ORDER BY network');res.json({methods:q.rows})});
app.post('/api/admin/payment-methods',admin,async(req,res)=>{const {network,address,enabled}=req.body;if(!NETS[network]||typeof address!=='string'||address.length>200)return res.status(400).json({error:'Invalid network or address'});await pool.query('UPDATE payment_methods SET address=$1,enabled=$2,updated_at=now() WHERE network=$3',[address.trim(),!!enabled,network]);await pool.query('INSERT INTO admin_audit(actor,action,target,details) VALUES($1,$2,$3,$4)',[req.adminActor,'payment_method_update',network,{enabled:!!enabled}]);res.json({ok:true})});
function supportContactUrl(type,value){const v=String(value||'').trim();if(type==='whatsapp'){const n=v.replace(/[^0-9]/g,'');return n?'https://wa.me/'+n:''}if(type==='telegram'){if(/^https:\/\/(t\.me|telegram\.me)\//i.test(v))return v;const u=v.replace(/^@/,'').replace(/[^A-Za-z0-9_]/g,'');return u?'https://t.me/'+u:''}if(type==='phone'){const n=v.replace(/[^0-9+]/g,'');return n?'tel:'+n:''}if(type==='email')return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v)?'mailto:'+v:'';if(type==='website'){try{const u=new URL(v);return u.protocol==='https:'?u.href:''}catch{return ''}}return ''}
app.get('/api/support/contact',async(req,res)=>{try{const q=await pool.query('SELECT enabled,contact_type,display_label,contact_value FROM support_contact WHERE id=1');const c=q.rows[0]||{};res.json({enabled:!!c.enabled,type:c.contact_type||'telegram',label:c.display_label||'Contact Support',value:c.contact_value||'',url:c.enabled?supportContactUrl(c.contact_type,c.contact_value):''})}catch(e){console.error('Load support contact failed:',e.message);res.status(503).json({error:'Support contact unavailable'})}});
app.get('/api/admin/support-contact',admin,async(req,res)=>{const q=await pool.query('SELECT enabled,contact_type,display_label,contact_value FROM support_contact WHERE id=1');res.json({contact:q.rows[0]||{enabled:false,contact_type:'telegram',display_label:'Contact Support',contact_value:''}})});
app.post('/api/admin/support-contact',admin,async(req,res)=>{const type=String(req.body.type||'telegram'),label=String(req.body.label||'Contact Support').trim().slice(0,50),value=String(req.body.value||'').trim().slice(0,300),enabled=!!req.body.enabled;if(!['whatsapp','telegram','phone','email','website'].includes(type)||!label||enabled&&!supportContactUrl(type,value))return res.status(400).json({error:'Choose a supported contact type and enter a valid contact value before enabling it'});await pool.query('UPDATE support_contact SET enabled=$1,contact_type=$2,display_label=$3,contact_value=$4,updated_at=now() WHERE id=1',[enabled,type,label,value]);await pool.query('INSERT INTO admin_audit(actor,action,target,details) VALUES($1,$2,$3,$4)',[req.adminActor,'support_contact_update',type,{enabled,label,value}]);res.json({ok:true,message:'Customer support contact saved'})});
app.get('/api/admin/members',admin,async(req,res)=>{const q=await pool.query('SELECT m.uid,m.email,m.username,m.status,m.registration_ip,m.created_at,w.balance FROM members m JOIN wallets w ON w.member_id=m.id ORDER BY m.id DESC LIMIT 500');res.json({members:q.rows})});
app.get('/api/admin/users',admin,async(req,res)=>{const term=String(req.query.q||'').trim();const q=await pool.query("SELECT uid,email,username,status,registration_ip,created_at,last_login_at,last_login_ip,last_login_user_agent FROM members WHERE ($1='' OR uid ILIKE '%'||$1||'%' OR email ILIKE '%'||$1||'%' OR username ILIKE '%'||$1||'%' OR COALESCE(registration_ip,'') ILIKE '%'||$1||'%') ORDER BY id DESC LIMIT 500",[term]);const device=ua=>{const v=String(ua||'');const browser=/Edg\//.test(v)?'Edge':/OPR\//.test(v)?'Opera':/Chrome\//.test(v)?'Chrome':/Firefox\//.test(v)?'Firefox':/Safari\//.test(v)?'Safari':'Unknown browser';const os=/Android/i.test(v)?'Android':/(iPhone|iPad|iPod)/i.test(v)?'iOS':/Windows/i.test(v)?'Windows':/Mac OS/i.test(v)?'macOS':/Linux/i.test(v)?'Linux':'Unknown OS';const form=/Mobile|Android|iPhone/i.test(v)?'Phone':/iPad|Tablet/i.test(v)?'Tablet':'Desktop';return v?`${form} · ${browser} · ${os}`:''};res.json({users:q.rows.map(m=>({uid:m.uid,email:m.email,username:m.username,status:m.status,registrationIp:m.registration_ip,registeredAt:m.created_at,method:'Email',lastLogin:m.last_login_at||'Not recorded',lastLoginIp:m.last_login_ip||'',lastLoginDevice:device(m.last_login_user_agent)}))})});
app.get('/api/admin/dashboard-stats',admin,async(req,res)=>{try{const [u,d,v]=await Promise.all([pool.query('SELECT COUNT(*)::int AS count FROM members'),pool.query("SELECT COUNT(*)::int AS count FROM deposits WHERE status='pending'"),pool.query("SELECT COUNT(*)::int AS count FROM visitor_presence WHERE last_seen_at>now()-interval '90 seconds'")]);const configured=[!!currentBongaUrl(),!!currentChaturbateUrl(),!!currentStripcashConfig().url].filter(Boolean).length;res.json({registeredUsers:u.rows[0].count,onlineVisitors:v.rows[0].count,pendingDeposits:d.rows[0].count,providerConnections:configured,providerTotal:3})}catch(e){res.status(503).json({error:'Could not load dashboard statistics'})}});
app.get('/api/admin/model-telegram-contacts',admin,async(req,res)=>{const q=await pool.query('SELECT provider,model_username,telegram_username,updated_at FROM model_telegram_contacts ORDER BY model_username');res.json({contacts:q.rows})});
app.post('/api/admin/model-telegram-contacts',admin,async(req,res)=>{const provider=String(req.body.provider||'bongacash'),model=String(req.body.modelUsername||'').trim(),telegram=String(req.body.telegramUsername||'').trim().replace(/^@/, '');if(!['bongacash'].includes(provider)||!model||model.length>120||! /^[A-Za-z0-9_]{5,32}$/.test(telegram))return res.status(400).json({error:'Choose a model and enter a valid Telegram username (5–32 letters, numbers or underscores).'});await pool.query('INSERT INTO model_telegram_contacts(provider,model_username,telegram_username) VALUES($1,$2,$3) ON CONFLICT(provider,model_username) DO UPDATE SET telegram_username=EXCLUDED.telegram_username,updated_at=now()',[provider,model,telegram]);await pool.query('INSERT INTO admin_audit(actor,action,target,details) VALUES($1,$2,$3,$4)',[req.adminActor,'model_telegram_contact_update',model,{provider,telegramUsername:telegram}]);res.json({ok:true,provider,modelUsername:model,telegramUsername:telegram})});
app.get('/api/model-telegram-contact/:provider/:username',auth,async(req,res)=>{try{const provider=String(req.params.provider||''),username=String(req.params.username||'');if(provider!=='bongacash'||!username||username.length>120)return res.status(400).json({error:'Invalid model'});const member=await pool.query("SELECT vip_level,private_access_unlocked_at,COALESCE((SELECT SUM(amount) FROM deposits WHERE member_id=$1 AND status='approved'),0) AS total FROM members WHERE id=$1",[req.member.memberId]);if(Number(member.rows[0]?.total||0)<500||!member.rows[0]?.private_access_unlocked_at||!['private_access','gold_vip'].includes(member.rows[0]?.vip_level))return res.status(403).json({error:'Unlock Private Access on the VIP page after reaching $500 in cumulative approved deposits.'});const q=await pool.query('SELECT telegram_username FROM model_telegram_contacts WHERE provider=$1 AND model_username=$2',[provider,username]);res.set('Cache-Control','no-store');res.json({telegramUsername:q.rows[0]?.telegram_username||null,vipEligible:true})}catch(e){res.status(503).json({error:'Could not verify Private Access eligibility'})}});

 app.post('/api/activity/private-chat-click',auth,async(req,res)=>{try{const model=String(req.body?.modelUsername||'').trim().slice(0,120);const provider=String(req.body?.provider||'bongacash').slice(0,40);const roomId=String(req.body?.roomId||'').slice(0,80)||null;if(!model)return res.status(400).json({error:'Model is required'});const w=await pool.query('SELECT balance FROM wallets WHERE member_id=$1',[req.member.memberId]);await pool.query(`INSERT INTO member_activity_events(member_id,uid,event_type,provider,model_username,room_id,ip,user_agent,balance_before,balance_after,actor,details) VALUES($1,$2,'private_chat_link_opened',$3,$4,$5,$6,$7,$8,$8,'member',$9)`,[req.member.memberId,req.member.uid,provider,model,roomId,ip(req),String(req.get('user-agent')||'').slice(0,500),w.rows[0]?.balance||0,{note:'External private-chat contact link opened; actual external chat connection cannot be verified by SEX-CHAT.'}]);res.json({ok:true,tracked:'private_chat_link_opened'})}catch(e){res.status(503).json({error:'Could not record private-chat action'})}});
 app.get('/api/admin/activity',admin,async(req,res)=>{try{const eventsPage=Math.max(1,Number.parseInt(req.query.eventsPage,10)||1),operationsPage=Math.max(1,Number.parseInt(req.query.operationsPage,10)||1),pageSize=10;const activeUsername=String(req.query.activeUsername||'').trim().slice(0,100),activeRoomId=String(req.query.activeRoomId||'').trim().slice(0,100),activeModel=String(req.query.activeModel||'').trim().slice(0,100),eventsUsername=String(req.query.eventsUsername||'').trim().slice(0,100),operationsUsername=String(req.query.operationsUsername||'').trim().slice(0,100);const [eventsCount,events,active,operationsCount,operations]=await Promise.all([
 pool.query(`SELECT COUNT(*)::int AS total FROM member_activity_events e LEFT JOIN members m ON m.id=e.member_id WHERE ($1='' OR COALESCE(m.username,'') ILIKE '%'||$1||'%' OR e.uid ILIKE '%'||$1||'%')`,[eventsUsername]),
 pool.query(`SELECT e.id,e.uid,m.username,e.event_type,e.provider,e.model_username,e.room_id,e.ip,e.user_agent,e.balance_before,e.balance_after,e.actor,e.details,e.created_at FROM member_activity_events e LEFT JOIN members m ON m.id=e.member_id WHERE ($1='' OR COALESCE(m.username,'') ILIKE '%'||$1||'%' OR e.uid ILIKE '%'||$1||'%') ORDER BY e.created_at DESC,e.id DESC LIMIT $2 OFFSET $3`,[eventsUsername,pageSize,(eventsPage-1)*pageSize]),
 pool.query(`SELECT m.uid,m.username,v.provider,v.model_username,v.id AS room_id,v.started_at,v.last_heartbeat_at,w.balance,e.ip,e.user_agent,e.balance_before,e.actor FROM viewing_sessions v JOIN members m ON m.id=v.member_id JOIN wallets w ON w.member_id=v.member_id LEFT JOIN LATERAL (SELECT ip,user_agent,balance_before,actor FROM member_activity_events WHERE room_id=v.id AND event_type='live_room_enter' ORDER BY id DESC LIMIT 1) e ON true WHERE v.status='active' AND v.last_heartbeat_at>now()-interval '90 seconds' AND ($1='' OR m.username ILIKE '%'||$1||'%' OR m.uid ILIKE '%'||$1||'%') AND ($2='' OR v.id ILIKE '%'||$2||'%') AND ($3='' OR v.model_username ILIKE '%'||$3||'%') ORDER BY v.started_at DESC LIMIT 200`,[activeUsername,activeRoomId,activeModel]),
 pool.query(`SELECT COUNT(*)::int AS total FROM (SELECT m.username,m.uid FROM ledger l JOIN members m ON m.id=l.member_id UNION ALL SELECT m.username,COALESCE(m.uid,a.target,'—') AS uid FROM admin_audit a LEFT JOIN members m ON m.uid=COALESCE(a.details->>'uid',a.target)) z WHERE ($1='' OR COALESCE(z.username,'') ILIKE '%'||$1||'%' OR COALESCE(z.uid,'') ILIKE '%'||$1||'%')`,[operationsUsername]),
 pool.query(`SELECT * FROM (
   SELECT 'ledger'::text AS source,l.id,m.uid,m.username,l.type AS operation,COALESCE(d.amount,ABS(l.amount)) AS amount,COALESCE(d.asset,'USD') AS currency,COALESCE(d.network,'—') AS network,l.balance_before,l.balance_after,l.actor,l.reason AS details,l.created_at
   FROM ledger l JOIN members m ON m.id=l.member_id LEFT JOIN deposits d ON d.id=l.deposit_id
   UNION ALL
   SELECT 'audit'::text AS source,a.id,COALESCE(m.uid,a.target,'—') AS uid,m.username,a.action AS operation,
     CASE WHEN COALESCE(a.details->>'amount','') ~ '^[0-9]+(\.[0-9]+)?$' THEN (a.details->>'amount')::numeric ELSE 0::numeric END AS amount,
     COALESCE(a.details->>'asset','—') AS currency,COALESCE(a.details->>'network','—') AS network,NULL::numeric AS balance_before,NULL::numeric AS balance_after,a.actor,a.details::text AS details,a.created_at
   FROM admin_audit a LEFT JOIN members m ON m.uid=COALESCE(a.details->>'uid',a.target)
 ) ops WHERE ($1='' OR COALESCE(ops.username,'') ILIKE '%'||$1||'%' OR COALESCE(ops.uid,'') ILIKE '%'||$1||'%') ORDER BY created_at DESC,id DESC LIMIT $2 OFFSET $3`,[operationsUsername,pageSize,(operationsPage-1)*pageSize])
 ]);const device=ua=>{const s=String(ua||'');let browser=/Edg\//.test(s)?'Edge':/OPR\//.test(s)?'Opera':/Chrome\//.test(s)?'Chrome':/Firefox\//.test(s)?'Firefox':/Safari\//.test(s)?'Safari':'Unknown browser';let os=/Android/i.test(s)?'Android':/(iPhone|iPad|iPod)/i.test(s)?'iOS':/Windows/i.test(s)?'Windows':/Mac OS/i.test(s)?'macOS':/Linux/i.test(s)?'Linux':'Unknown OS';let form=/Mobile|Android|iPhone/i.test(s)?'Phone':/iPad|Tablet/i.test(s)?'Tablet':'Desktop';return `${form} · ${browser} · ${os}`};const et=Number(eventsCount.rows[0]?.total||0),ot=Number(operationsCount.rows[0]?.total||0);res.json({events:events.rows.map(e=>({...e,device:device(e.user_agent)})),activeRooms:active.rows.map(x=>({...x,device:device(x.user_agent)})),operations:operations.rows,eventsPage,eventsPageSize:pageSize,eventsTotal:et,eventsTotalPages:Math.max(1,Math.ceil(et/pageSize)),operationsPage,operationsPageSize:pageSize,operationsTotal:ot,operationsTotalPages:Math.max(1,Math.ceil(ot/pageSize))})}catch(e){console.error('Admin activity query failed:',e.message);res.status(503).json({error:'Could not load activity logs'})}});
 app.get('/api/admin/notifications',admin,async(req,res)=>{try{const q=await pool.query('SELECT id,type,title,message,details,created_at,read_at FROM admin_notifications ORDER BY id DESC LIMIT 50');res.json({notifications:q.rows,unread:q.rows.filter(x=>!x.read_at).length})}catch(e){res.status(503).json({error:'Could not load notifications'})}});
 app.post('/api/admin/notifications/:id/read',admin,async(req,res)=>{await pool.query('UPDATE admin_notifications SET read_at=COALESCE(read_at,now()) WHERE id=$1',[req.params.id]);res.json({ok:true})});
 app.post('/api/admin/notifications/read-all',admin,async(req,res)=>{await pool.query('UPDATE admin_notifications SET read_at=COALESCE(read_at,now()) WHERE read_at IS NULL');res.json({ok:true})});
app.get('/api/announcements',async(req,res)=>{try{const q=await pool.query("SELECT id,title,message,images,button_label,button_url,created_at FROM frontend_announcements WHERE active=true ORDER BY id DESC LIMIT 20");res.set('Cache-Control','no-store');res.json({announcements:q.rows})}catch(e){res.status(503).json({error:'Could not load announcements'})}});
app.post('/api/admin/announcements',admin,async(req,res)=>{try{const title=String(req.body?.title||'').trim(),message=String(req.body?.message||'').trim(),buttonLabel=String(req.body?.buttonLabel||'').trim(),buttonUrl=String(req.body?.buttonUrl||'').trim(),images=Array.isArray(req.body?.images)?req.body.images:[];if(!title||title.length>120||!message||message.length>3000)return res.status(400).json({error:'Enter a title (max 120) and message (max 3000).'});if(images.length>6||images.some(x=>typeof x!=='string'||!/^data:image\/(png|jpeg|webp);base64,/.test(x)||x.length>2100000))return res.status(400).json({error:'Upload up to 6 PNG, JPG or WEBP images; each must be 1.5 MB or smaller.'});if(buttonUrl){let u;try{u=new URL(buttonUrl)}catch{return res.status(400).json({error:'Button link must be a valid HTTPS URL.'})}if(u.protocol!=='https:')return res.status(400).json({error:'Button link must use HTTPS.'})}const q=await pool.query('INSERT INTO frontend_announcements(title,message,images,button_label,button_url) VALUES($1,$2,$3::jsonb,$4,$5) RETURNING id,title,message,images,button_label,button_url,created_at',[title,message,JSON.stringify(images),buttonLabel||null,buttonUrl||null]);io.emit('announcement:new',q.rows[0]);res.json({ok:true,id:q.rows[0].id,deliveredTo:'connected visitors',pushedRealtime:true})}catch(e){console.error('Announcement push failed:',e.message);res.status(503).json({error:'Could not publish announcement'})}});
app.get('/api/admin/announcements',admin,async(req,res)=>{try{const q=await pool.query('SELECT id,title,message,images,button_label,button_url,active,created_at FROM frontend_announcements ORDER BY id DESC LIMIT 50');res.json({announcements:q.rows})}catch(e){res.status(503).json({error:'Could not load announcements'})}});
app.post('/api/admin/announcements/:id/toggle',admin,async(req,res)=>{try{const active=!!req.body?.active;await pool.query('UPDATE frontend_announcements SET active=$1 WHERE id=$2',[active,req.params.id]);res.json({ok:true,active})}catch(e){res.status(503).json({error:'Could not update announcement'})}});
app.post('/api/admin/announcements/:id/republish',admin,async(req,res)=>{try{const q=await pool.query("UPDATE frontend_announcements SET active=true,created_at=now() WHERE id=$1 RETURNING id,title,message,images,button_label,button_url,active,created_at",[req.params.id]);if(!q.rowCount)return res.status(404).json({error:'Announcement not found'});io.emit('announcement:new',q.rows[0]);res.json({ok:true,announcement:q.rows[0],pushedRealtime:true})}catch(e){console.error('Announcement republish failed:',e.message);res.status(503).json({error:'Could not republish announcement'})}});
 app.delete('/api/admin/announcements/:id',admin,async(req,res)=>{try{const q=await pool.query('DELETE FROM frontend_announcements WHERE id=$1 RETURNING id',[req.params.id]);if(!q.rowCount)return res.status(404).json({error:'Announcement not found'});io.emit('announcement:deleted',{id:Number(req.params.id)});res.json({ok:true,id:Number(req.params.id)})}catch(e){console.error('Announcement delete failed:',e.message);res.status(503).json({error:'Could not delete announcement'})}});

 app.get('/api/admin/audit',admin,async(req,res)=>{const q=await pool.query('SELECT * FROM admin_audit ORDER BY id DESC LIMIT 500');res.json({logs:q.rows})});
// Chaturbate official affiliate room listing. The configured URL is stored in PostgreSQL;
// public requests wait for the first refresh so members do not receive a stale empty cache.
let chaturbateSavedUrl = process.env.CHATURBATE_API_URL || '';
let chaturbateSavedEmbedTemplate = '';
function currentChaturbateEmbedTemplate(){const raw=chaturbateSavedEmbedTemplate||process.env.CHATURBATE_EMBED_URL_TEMPLATE||'';try{return normalizeCbEmbedTemplate(raw)}catch{return raw}}
// Accept the exact iframe snippet generated by Chaturbate Promo Tools as well as
// a bare src URL. Chaturbate's affiliate embed may use its cbxyz.com tracking host.
function normalizeCbEmbedTemplate(value){
  let raw=String(value||'').trim(); if(!raw)return '';
  const src=raw.match(/<iframe\b[^>]*\bsrc\s*=\s*[\"']([^\"']+)[\"']/i); if(src)raw=src[1];
  raw=raw.replace(/&amp;/gi,'&').replaceAll('\\/','/');
  let u=new URL(raw);
  const allowed=(u.protocol==='https:'&&((u.hostname==='chaturbate.com'&&(u.pathname.startsWith('/affiliates/in/')||u.pathname.startsWith('/embed/')||u.pathname.startsWith('/in/')))||(u.hostname==='cbxyz.com'&&u.pathname.startsWith('/in/'))));
  if(!allowed)throw new Error('Use the HTTPS Embed Cam URL generated by Chaturbate Promo Tools (chaturbate.com or cbxyz.com).');
  // The same authorized Embed Cam template must target the selected live room.
  u.searchParams.set('room','{username}');
  return u.toString().replace(/%7Busername%7D/ig,'{username}');
}
function safeCbEmbedTemplate(value){try{const raw=normalizeCbEmbedTemplate(value);if(!raw)return true;if(!raw.includes('{username}'))return false;const u=new URL(raw.replaceAll('{username}','sexchat_test_room'));return u.protocol==='https:'&&((u.hostname==='chaturbate.com'&&(u.pathname.startsWith('/affiliates/in/')||u.pathname.startsWith('/embed/')||u.pathname.startsWith('/in/')))||(u.hostname==='cbxyz.com'&&u.pathname.startsWith('/in/')));}catch{return false;}}
function extractCbIframeSrc(value){
  const raw=String(value||'').trim(); if(!raw)return '';
  const match=raw.match(/<iframe\b[^>]*\bsrc\s*=\s*[\"']([^\"']+)[\"']/i);
  return (match?match[1]:raw).replace(/&amp;/gi,'&').replaceAll('\\/','/').replace(/^\/\//,'https://').trim();
}
function safeCbEmbedCandidate(value){try{const src=extractCbIframeSrc(value);const u=new URL(src);return u.protocol==='https:'&&((u.hostname==='chaturbate.com'&&(u.pathname.startsWith('/affiliates/in/')||u.pathname.startsWith('/embed/')||u.pathname.startsWith('/in/')))||(u.hostname==='cbxyz.com'&&u.pathname.startsWith('/in/')));}catch{return false;}}
function buildCbRoomEmbed(model,username){
  // API v2 may return iframe_embed as a complete iframe snippet, not a URL.
  const rawCandidates=[model?.embedChatUrl,model?.embedUrl,model?.iframe_embed,model?.iframeEmbed,model?.iframe_embed_revshare,model?.iframeEmbedRevshare,model?.playerUrl,model?.player_url];
  for(const raw of rawCandidates){
    const src=extractCbIframeSrc(raw); if(!src)continue;
    try{
      const u=new URL(src.replaceAll('{username}',encodeURIComponent(username)));
      if(!safeCbEmbedCandidate(u.toString()))continue;
      // If the API returned a generic authorized affiliate embed, bind it to this room.
      if(!u.searchParams.get('room')||u.searchParams.get('room')==='{username}')u.searchParams.set('room',username);
      return u.toString();
    }catch{}
  }
  const template=currentChaturbateEmbedTemplate();
  if(template&&safeCbEmbedTemplate(template))return template.replaceAll('{username}',encodeURIComponent(username));
  return '';
}
let cbCache = { status: chaturbateSavedUrl ? 'not-fetched' : 'not-configured', count: 0, rooms: [], error: null, fetchedAt: null };
let cbRefreshPromise = null;
let cbLastAttemptAt = 0;
function currentChaturbateUrl() { return chaturbateSavedUrl || process.env.CHATURBATE_API_URL || ''; }
function safeCbUrl(value) {
  try {
    const u = new URL(String(value || ''));
    return u.protocol === 'https:' && u.hostname === 'chaturbate.com' && u.pathname.startsWith('/api/public/affiliates/onlinerooms/');
  } catch { return false; }
}
async function refreshChaturbate() {
  if (cbRefreshPromise) return cbRefreshPromise;
  cbRefreshPromise = (async () => {
    const url = currentChaturbateUrl();
    if (!url) throw new Error('Chaturbate API URL is not configured. Save the official affiliate Users Online API URL in Admin → Live API / WebSocket.');
    if (!safeCbUrl(url)) throw new Error('Invalid Chaturbate API URL. Use the official https://chaturbate.com/api/public/affiliates/onlinerooms/ endpoint.');
    cbLastAttemptAt = Date.now();
    const requestUrl = new URL(url);
    if (!requestUrl.searchParams.has('format')) requestUrl.searchParams.set('format', 'json');
    if (!requestUrl.searchParams.has('limit')) requestUrl.searchParams.set('limit', '50');
    if (!requestUrl.searchParams.has('gender')) requestUrl.searchParams.set('gender', 'f');
    const response = await fetch(requestUrl.toString(), { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(20000) });
    if (!response.ok) throw new Error('Chaturbate API returned HTTP ' + response.status);
    const payload = await response.json();
    const rooms = Array.isArray(payload) ? payload : (Array.isArray(payload?.rooms) ? payload.rooms : Array.isArray(payload?.results) ? payload.results : Array.isArray(payload?.data) ? payload.data : Array.isArray(payload?.data?.rooms) ? payload.data.rooms : null);
    if (!rooms) throw new Error('Chaturbate API response did not contain a recognized rooms array. Check the official affiliate API response format.');
    cbCache = { status: 'connected', count: rooms.length, rooms, error: null, fetchedAt: new Date().toISOString() };
    io.emit('provider:chaturbate:rooms', { count: rooms.length, fetchedAt: cbCache.fetchedAt });
    return cbCache;
  })().catch(error => {
    cbCache = { ...cbCache, status: 'error', error: error.message };
    throw error;
  }).finally(() => { cbRefreshPromise = null; });
  return cbRefreshPromise;
}
app.get('/api/providers/chaturbate/rooms', async (req, res) => {
  const stale = !cbCache.fetchedAt || Date.now() - Date.parse(cbCache.fetchedAt) > 300000;
  if (stale && currentChaturbateUrl() && !cbRefreshPromise && Date.now() - cbLastAttemptAt >= 60000) {
    try { await refreshChaturbate(); } catch (error) { /* return the explicit cache error below */ }
  }
  res.json(cbCache);
});
app.get('/api/admin/providers/config', admin, (req, res) => {
  res.json({ configured: !!currentChaturbateUrl(), url: currentChaturbateUrl(), embedTemplate: currentChaturbateEmbedTemplate(), embedConfigured: !!currentChaturbateEmbedTemplate(), source: chaturbateSavedUrl ? 'database' : (process.env.CHATURBATE_API_URL ? 'railway-variable' : 'missing'), status: cbCache.status, count: cbCache.count, fetchedAt: cbCache.fetchedAt, error: cbCache.error });
});
app.post('/api/admin/providers/config', admin, async (req, res) => {
  const url = String(req.body?.chaturbateApiUrl || '').trim();
  let embedTemplate=''; try { embedTemplate=normalizeCbEmbedTemplate(req.body?.chaturbateEmbedTemplate||''); } catch(error) { return res.status(400).json({error:error.message}); }
  if (!safeCbUrl(url)) return res.status(400).json({ error: 'Enter the official Chaturbate affiliate Users Online API URL.' });
  if (!safeCbEmbedTemplate(embedTemplate)) return res.status(400).json({error:'Paste the Chaturbate Promo Tools iframe src (or full iframe code). The room parameter will be set to {username} automatically.'});
  try {
    await pool.query("INSERT INTO app_settings(key,value,updated_at) VALUES('chaturbate_api_url',$1::jsonb,now()) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()", [JSON.stringify({ url })]);
    await pool.query("INSERT INTO app_settings(key,value,updated_at) VALUES('chaturbate_embed_template',$1::jsonb,now()) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()",[JSON.stringify({template:embedTemplate})]);
    const apiUrlChanged = url !== chaturbateSavedUrl;
    chaturbateSavedUrl = url; chaturbateSavedEmbedTemplate=embedTemplate;
    if(apiUrlChanged) cbCache = { status: 'configured', count: 0, rooms: [], error: null, fetchedAt: null };
    res.json({ ok: true, message: 'Chaturbate API and Embed Cam settings saved in PostgreSQL.', embedConfigured:!!embedTemplate, embedTemplate });
  } catch (error) { res.status(500).json({ error: 'Could not save Chaturbate API URL.' }); }
});
app.post('/api/admin/providers/chaturbate/embed-test', admin, async (req,res)=>{try{const template=normalizeCbEmbedTemplate(req.body?.template||currentChaturbateEmbedTemplate());if(!template)return res.status(400).json({ok:false,error:'Save a Chaturbate Embed Cam template first.'});if(!safeCbEmbedTemplate(template))return res.status(400).json({ok:false,error:'The Embed Cam template is not a supported HTTPS Chaturbate affiliate URL.'});const preview=template.replaceAll('{username}','sexchat_test_room');res.json({ok:true,provider:'chaturbate',valid:true,message:'Embed Cam URL format is valid. Actual playback still depends on the provider making the selected room embeddable.',previewUrl:preview});}catch(e){res.status(400).json({ok:false,error:e.message})}});
app.post('/api/admin/providers/chaturbate/refresh', admin, async (req, res) => { try { const data=await refreshChaturbate(); res.json({ok:true,provider:'chaturbate',count:data.count,fetchedAt:data.fetchedAt,preview:data.rooms.slice(0,3)}); } catch(error) { res.status(502).json({ok:false,error:error.message,cachedCount:cbCache.count}); } });
app.post('/api/admin/providers/chaturbate/test', admin, async (req, res) => {
  try {
    const data = await refreshChaturbate();
    res.json({ ok: true, provider: 'chaturbate', count: data.count, fetchedAt: data.fetchedAt, preview: data.rooms.slice(0, 3) });
  } catch (error) { res.status(502).json({ ok: false, error: error.message, cachedCount: cbCache.count }); }
});
const {fetchStripcashModels}=require('./providers/stripcash');
let stripcashSavedConfig={};
let stripcashCache={provider:'stripcash',status:'not-configured',count:0,models:[],error:null,fetchedAt:null};
function currentStripcashConfig(){return {url:stripcashSavedConfig.url||process.env.STRIPCASH_MODELS_URL||'',token:process.env.STRIPCASH_BEARER_TOKEN||'',arrayPath:process.env.STRIPCASH_MODELS_ARRAY_PATH||'models',userId:String(stripcashSavedConfig.userId||process.env.STRIPCASH_PLAYER_USER_ID||'51095e4473ceb21faab394d0bab32f870ba82ba836049920f3a3d106980527c0').trim()};}
function buildStripcashPlayerUrl(model,username){const cfg=currentStripcashConfig();if(!cfg.userId)return '';const u=new URL('https://creative.whitetrafsa.com/widgets/Player');u.searchParams.set('modelName',String(model?.username||username));u.searchParams.set('userId',cfg.userId);u.searchParams.set('volumeControl','1');u.searchParams.set('fullscreen','1');return u.toString();}
async function refreshStripcash(){const cfg=currentStripcashConfig();if(!cfg.url)throw new Error('Enter your authorized Stripchat / Stripcash API URL first.');const data=await fetchStripcashModels(cfg);stripcashCache={...data,status:'connected',error:null};io.emit('provider:stripcash:rooms',{count:data.count,fetchedAt:data.fetchedAt});return stripcashCache;}
app.get('/api/admin/providers/stripcash/config',admin,(req,res)=>{const cfg=currentStripcashConfig();res.json({configured:!!cfg.url,url:cfg.url,userId:cfg.userId,source:stripcashSavedConfig.url?'database':(process.env.STRIPCASH_MODELS_URL?'railway-variable':'missing'),status:stripcashCache.status,count:stripcashCache.count,error:stripcashCache.error,tokenConfigured:!!cfg.token});});
app.post('/api/admin/providers/stripcash/config',admin,async(req,res)=>{try{const url=String(req.body?.url||'').trim(),userId=String(req.body?.userId||process.env.STRIPCASH_PLAYER_USER_ID||'51095e4473ceb21faab394d0bab32f870ba82ba836049920f3a3d106980527c0').trim();if(!url) return res.status(400).json({error:'Enter the authorized Stripchat / Stripcash API URL.'});const parsed=new URL(url);if(parsed.protocol!=='https:'||!['stripchat.com','www.stripchat.com','stripcash.com','www.stripcash.com','api.stripcash.com','go.whitetrafsa.com'].includes(parsed.hostname))return res.status(400).json({error:'Use an HTTPS URL from the official Stripchat / Stripcash provider domain.'});if(!userId)return res.status(400).json({error:'Enter the Stripcash User ID shown in the official Player iframe documentation.'});if(userId.length>200)return res.status(400).json({error:'Stripcash User ID is too long.'});await pool.query("INSERT INTO app_settings(key,value,updated_at) VALUES('stripcash_models_config',$1::jsonb,now()) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()",[JSON.stringify({url,userId})]);stripcashSavedConfig={url,userId};stripcashCache={provider:'stripcash',status:'configured',count:0,models:[],error:null,fetchedAt:null};res.json({ok:true,message:'Stripchat / Stripcash API URL saved in PostgreSQL.'});}catch(e){res.status(400).json({error:e.message||'Could not save provider URL.'});}});
app.post('/api/admin/providers/stripcash/test',admin,async(req,res)=>{try{const data=await refreshStripcash();res.json({ok:true,provider:'stripcash',count:data.count,fetchedAt:data.fetchedAt,preview:data.models.slice(0,3)});}catch(e){stripcashCache={...stripcashCache,status:'error',error:e.message};res.status(502).json({ok:false,error:e.message,cachedCount:stripcashCache.count});}});
app.post('/api/admin/providers/stripcash/refresh',admin,async(req,res)=>{try{res.json(await refreshStripcash());}catch(e){stripcashCache={...stripcashCache,status:'error',error:e.message};res.status(502).json({error:e.message});}});
app.get('/api/providers/stripcash/rooms',async(req,res)=>{const stale=!stripcashCache.fetchedAt||Date.now()-Date.parse(stripcashCache.fetchedAt)>300000;if(stale&&currentStripcashConfig().url){try{await refreshStripcash()}catch(e){/* return the last provider status and diagnostic */}}res.json(stripcashCache)});

// BongaCash Models Online V2 integration. The URL is environment-backed for
// persistence; an admin-saved override lasts until this process restarts.
let bongaRuntimeUrl = '';
let bongaSavedUrl = '';
let bongaCache = { status: 'not-configured', count: 0, models: [], error: null, fetchedAt: null };
let bongaRefreshPromise = null;
let bongaLastAttemptAt = 0;
function currentBongaUrl() { return bongaRuntimeUrl || bongaSavedUrl || process.env.BONGACASH_MODELS_URL || ''; }
async function refreshBongaCash() {
  if (bongaRefreshPromise) return bongaRefreshPromise;
  bongaLastAttemptAt = Date.now();
  bongaRefreshPromise = (async () => {
    const url = currentBongaUrl();
    if (!url) throw new Error('BONGACASH_MODELS_URL is not configured. Add the generated JSON URL in Railway Variables.');
    const data = await fetchBongaCashModels({ url, limit: 50 });
    bongaCache = { ...data, error: null };
    io.emit('provider:bongacash:rooms', { count: data.count, fetchedAt: data.fetchedAt });
    return bongaCache;
  })().catch(error => {
    bongaCache = { ...bongaCache, status: 'error', error: error.message };
    throw error;
  }).finally(() => { bongaRefreshPromise = null; });
  return bongaRefreshPromise;
}
app.get('/api/providers/bongacash/rooms', async (req, res) => {
  const refreshWindowMs = Math.max(60000, Math.min(3600000, Number(process.env.BONGACASH_REFRESH_MS) || 300000));
  let isStale = !bongaCache.fetchedAt || (Date.now() - Date.parse(bongaCache.fetchedAt) > refreshWindowMs);
  if (isStale && currentBongaUrl() && !bongaRefreshPromise && Date.now() - bongaLastAttemptAt >= 60000) {
    try { await refreshBongaCash(); } catch (error) { /* expose the provider error in the response */ }
    isStale = !bongaCache.fetchedAt || (Date.now() - Date.parse(bongaCache.fetchedAt) > refreshWindowMs);
  }
  res.json({ provider: 'bongacash', status: bongaCache.status, count: bongaCache.count, models: bongaCache.models || [], fetchedAt: bongaCache.fetchedAt, stale: isStale, error: bongaCache.error, diagnostics: bongaCache.diagnostics || null });
});
app.get('/api/admin/providers/bongacash/config', admin, (req, res) => {
  res.json({ configured: !!currentBongaUrl(), url: currentBongaUrl(), source: bongaRuntimeUrl ? 'runtime' : (bongaSavedUrl ? 'database' : (process.env.BONGACASH_MODELS_URL ? 'railway-variable' : 'missing')), limit: 50, refreshMs: Number(process.env.BONGACASH_REFRESH_MS) || 300000, status: bongaCache.status, count: bongaCache.count, fetchedAt: bongaCache.fetchedAt, error: bongaCache.error });
});
app.post('/api/admin/providers/bongacash/config', admin, async (req, res) => {
  try {
    const url = String(req.body?.url || '').trim();
    validateModelsUrl(url);
    await pool.query("INSERT INTO app_settings(key,value,updated_at) VALUES('bongacash_models_url',$1::jsonb,now()) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()", [JSON.stringify({url})]);
    bongaRuntimeUrl = ''; bongaSavedUrl = url;
    bongaCache = { status: 'configured', count: 0, models: [], error: null, fetchedAt: null };
    res.json({ ok: true, message: 'BongaCash API URL saved permanently in PostgreSQL. It remains active until an administrator changes it.', persistent: true });
  } catch (error) { res.status(400).json({ error: error.message }); }
});
app.post('/api/admin/providers/bongacash/test', admin, async (req, res) => {
  try {
    const data = await refreshBongaCash();
    res.json({ ok: true, provider: 'bongacash', count: data.count, requestedLimit: data.requestedLimit, fetchedAt: data.fetchedAt, diagnostics: data.diagnostics || null, preview: data.models.slice(0, 3) });
  } catch (error) { res.status(502).json({ ok: false, error: error.message, cachedCount: bongaCache.count }); }
});
app.post('/api/admin/providers/bongacash/refresh', admin, async (req, res) => {
  try {
    const data = await refreshBongaCash();
    res.json({ ok: true, count: data.count, fetchedAt: data.fetchedAt });
  } catch (error) { res.status(502).json({ ok: false, error: error.message, cachedCount: bongaCache.count }); }
});
const bongaRefreshMs = Math.max(60000, Math.min(3600000, Number(process.env.BONGACASH_REFRESH_MS) || 300000));
setInterval(() => { if (currentBongaUrl()) refreshBongaCash().catch(error => console.error('BongaCash refresh failed:', error.message)); }, bongaRefreshMs).unref();
setInterval(() => { if (currentChaturbateUrl()) refreshChaturbate().catch(error => console.error('Chaturbate refresh failed:', error.message)); }, 300000).unref();


// Server-authoritative BongaCash viewing billing: 10-second preview, then $1 per full minute.
const LIVE_RATE_USD = 1;
const LIVE_FREE_SECONDS = 10;
const LIVE_HEARTBEAT_TIMEOUT_MS = 35000;
async function billViewingSession(sessionId) {
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    const sq = await c.query("SELECT * FROM viewing_sessions WHERE id=$1 AND status='active' FOR UPDATE", [sessionId]);
    if (!sq.rowCount) { await c.query('COMMIT'); return { status: 'ended', canContinue: false }; }
    const session = sq.rows[0];
    const heartbeatAge = Date.now() - new Date(session.last_heartbeat_at).getTime();
    const heartbeatExpired = heartbeatAge > LIVE_HEARTBEAT_TIMEOUT_MS;
    // If the browser disappeared, bill only complete minutes up to its last
    // confirmed heartbeat, never beyond the last confirmed active time.
    const billingCutoff = heartbeatExpired ? new Date(session.last_heartbeat_at).getTime() : Date.now();
    const elapsed = billingCutoff - new Date(session.last_billed_at).getTime();
    const dueMinutes = Math.max(0, Math.floor(elapsed / 60000));
    const wq = await c.query('SELECT balance FROM wallets WHERE member_id=$1 FOR UPDATE', [session.member_id]);
    let balance = Number(wq.rows[0]?.balance || 0);
    let billed = 0;
    let processedMinutes = 0;
    let status = 'active';
    for (let i = 0; i < dueMinutes; i++) {
      if (balance + 1e-9 < LIVE_RATE_USD) {
        status = 'insufficient';
        await c.query("UPDATE viewing_sessions SET status='insufficient',ended_at=now(),ended_reason='insufficient_balance' WHERE id=$1", [sessionId]);
        break;
      }
      const minuteNo = Number(session.billed_minutes) + processedMinutes + 1;
      const idempotencyKey = `viewing:${sessionId}:${minuteNo}`;
      const priorCharge = await c.query('SELECT id FROM ledger WHERE idempotency_key=$1', [idempotencyKey]);
      if (priorCharge.rowCount) {
        await c.query("UPDATE viewing_sessions SET last_billed_at=last_billed_at+interval '1 minute',billed_minutes=billed_minutes+1 WHERE id=$1", [sessionId]);
        processedMinutes++;
        continue;
      }
      const before = balance;
      const debit = await c.query('UPDATE wallets SET balance=balance-$1,updated_at=now() WHERE member_id=$2 AND balance >= $1 RETURNING balance', [LIVE_RATE_USD, session.member_id]);
      if (!debit.rowCount) {
        status = 'insufficient';
        await c.query("UPDATE viewing_sessions SET status='insufficient',ended_at=now(),ended_reason='insufficient_balance' WHERE id=$1", [sessionId]);
        break;
      }
      balance = Number(debit.rows[0].balance);
      await c.query(`INSERT INTO ledger(member_id,type,amount,balance_before,balance_after,reason,actor,idempotency_key)
        VALUES($1,'viewing_charge',$2,$3,$4,$5,'system',$6)`,
        [session.member_id, -LIVE_RATE_USD, before, balance, `${session.provider} viewing: ${session.model_username}, minute ${minuteNo}`, idempotencyKey]);
      await c.query("UPDATE viewing_sessions SET last_billed_at=last_billed_at+interval '1 minute',billed_minutes=billed_minutes+1 WHERE id=$1", [sessionId]);
      processedMinutes++;
      billed++;
    }
    if (heartbeatExpired && status === 'active') {
      await c.query("UPDATE viewing_sessions SET status='ended',ended_at=now(),ended_reason='heartbeat_timeout' WHERE id=$1 AND status='active'", [sessionId]);
      status = 'ended';
    }
    const finalSession = await c.query('SELECT status,billed_minutes FROM viewing_sessions WHERE id=$1', [sessionId]);
    await c.query('COMMIT');
    return { status: finalSession.rows[0]?.status || status, canContinue: (finalSession.rows[0]?.status || status) === 'active', balance: balance.toFixed(2), billedMinutes: Number(finalSession.rows[0]?.billed_minutes || 0), chargedNow: billed * LIVE_RATE_USD };
  } catch (error) {
    await c.query('ROLLBACK').catch(() => {});
    throw error;
  } finally { c.release(); }
}

app.post('/api/viewing/start', auth, async (req, res) => {
  const username = String(req.body?.username || '').trim();
  const provider = String(req.body?.provider || 'bongacash').toLowerCase();
  if (!username || !['bongacash','chaturbate','stripcash'].includes(provider)) return res.status(400).json({ error: 'Select a supported live creator first.' });
  // Revalidate Chaturbate listings before starting a paid session so an old
  // five-minute cache does not send members into rooms that have gone offline.
  if(provider==='chaturbate'&&(!cbCache.fetchedAt||Date.now()-Date.parse(cbCache.fetchedAt)>60000)){
    try{await refreshChaturbate()}catch(error){if(!cbCache.rooms?.length)return res.status(503).json({error:'Chaturbate could not refresh its live-room list: '+error.message})}
  }
  let model = null;
  if(provider==='bongacash') model=(bongaCache.models||[]).find(item=>String(item.username).toLowerCase()===username.toLowerCase());
  if(provider==='chaturbate') model=(cbCache.rooms||[]).find(item=>String(item.username||'').toLowerCase()===username.toLowerCase());
  if(provider==='stripcash') model=(stripcashCache.models||[]).find(item=>String(item.username||'').toLowerCase()===username.toLowerCase());
  let embedChatUrl='';
  if(provider==='chaturbate'&&model)embedChatUrl=buildCbRoomEmbed(model,username);
  else embedChatUrl=model?.embedChatUrl||model?.embedUrl||model?.iframe_embed||model?.iframeEmbed||model?.playerUrl||model?.player_url||'';
  if(provider==='stripcash'&&model&&!embedChatUrl){embedChatUrl=buildStripcashPlayerUrl(model,username);if(!embedChatUrl&&!currentStripcashConfig().userId)return res.status(409).json({error:'Stripchat / Stripcash Player User ID is missing. In Admin → Live API / WebSocket, enter the User ID from the official Stripcash Player iframe code, then save the provider settings.'});}
  if (!model) return res.status(404).json({error:'This room is no longer in the provider live list. Refresh creators and select a room that is currently online.'});
  if (!embedChatUrl) return res.status(409).json({ error: provider==='chaturbate'?'Chaturbate Embed Cam is not configured or the saved template is invalid. In Admin → Live API / WebSocket, save the iframe src from Chaturbate Promo Tools → Embed Cam.':'This creator does not currently have an available provider-authorized embedded player URL. Please choose another live creator.' });
  try {
    const existingSessions = await pool.query("SELECT id FROM viewing_sessions WHERE member_id=$1 AND status='active'", [req.member.memberId]);
    for (const row of existingSessions.rows) await billViewingSession(row.id);
  } catch (error) {
    console.error('Settle previous viewing session failed:', error.message);
    return res.status(503).json({ error: 'Could not safely close the previous viewing session. Please try again.' });
  }
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    const wallet = await c.query('SELECT balance FROM wallets WHERE member_id=$1 FOR UPDATE', [req.member.memberId]);
    const balance = Number(wallet.rows[0]?.balance || 0);
    if (balance + 1e-9 < LIVE_RATE_USD) {
      await c.query('ROLLBACK');
      return res.status(402).json({ error: 'Your wallet balance is too low to start a paid live room. Please add funds first.', balance: balance.toFixed(2), requiredBalance: LIVE_RATE_USD });
    }
    await c.query("UPDATE viewing_sessions SET status='ended',ended_at=now(),ended_reason='replaced_by_new_room' WHERE member_id=$1 AND status='active'", [req.member.memberId]);
    let sessionId = '';
    for (let attempt = 0; attempt < 12; attempt++) {
      const candidate = String(crypto.randomInt(100000, 1000000));
      const taken = await c.query('SELECT 1 FROM viewing_sessions WHERE id=$1 LIMIT 1', [candidate]);
      if (!taken.rowCount) { sessionId = candidate; break; }
    }
    if (!sessionId) throw new Error('Could not allocate a unique six-digit room ID');
    const started = await c.query(`INSERT INTO viewing_sessions(id,member_id,provider,model_username,free_until,last_billed_at,last_heartbeat_at)
      VALUES($1,$2,$3,$4,now()+($5::text||' seconds')::interval,now()+($5::text||' seconds')::interval,now()) RETURNING started_at,free_until`,
      [sessionId, req.member.memberId, provider, model.username, LIVE_FREE_SECONDS]);
    await c.query(`INSERT INTO member_activity_events(member_id,uid,event_type,provider,model_username,room_id,ip,user_agent,balance_before,balance_after,actor,details) VALUES($1,$2,'live_room_enter',$3,$4,$5,$6,$7,$8,$8,'member',$9)`,[req.member.memberId,req.member.uid,provider,model.username,sessionId,ip(req),String(req.get('user-agent')||'').slice(0,500),balance,{displayName:model.displayName||model.username}]);
    await c.query('COMMIT');
    res.status(201).json({ ok: true, provider, sessionId, embedChatUrl, model: { username: model.username, displayName: model.displayName, age: model.age, country: model.country, city: model.city, viewers: model.viewers, thumbnail: model.thumbnail }, embedChatUrl, balance: balance.toFixed(2), ratePerMinute: LIVE_RATE_USD, freeSeconds: LIVE_FREE_SECONDS, startedAt: started.rows[0].started_at, freeUntil: started.rows[0].free_until });
  } catch (error) {
    await c.query('ROLLBACK').catch(() => {});
    console.error('Start viewing session failed:', error.message);
    res.status(500).json({ error: 'Could not start the live room. Please try again.' });
  } finally { c.release(); }
});

app.post('/api/viewing/heartbeat', auth, async (req, res) => {
  const sessionId = String(req.body?.sessionId || '');
  if (!sessionId) return res.status(400).json({ error: 'Viewing session is required.' });
  try {
    const updated = await pool.query("UPDATE viewing_sessions SET last_heartbeat_at=now() WHERE id=$1 AND member_id=$2 AND status='active' RETURNING id", [sessionId, req.member.memberId]);
    if (!updated.rowCount) return res.status(410).json({ ok: false, status: 'ended', canContinue: false, error: 'This viewing session has ended.' });
    const billing = await billViewingSession(sessionId);
    const w = await pool.query('SELECT balance FROM wallets WHERE member_id=$1', [req.member.memberId]);
    res.json({ ok: true, ...billing, balance: w.rows[0]?.balance || billing.balance || '0', ratePerMinute: LIVE_RATE_USD });
  } catch (error) {
    console.error('Viewing heartbeat failed:', error.message);
    res.status(503).json({ ok: false, error: 'Could not verify your viewing session. Playback has been paused for safety.' });
  }
});

app.post('/api/viewing/stop', auth, async (req, res) => {
  const sessionId = String(req.body?.sessionId || '');
  if (!sessionId) return res.json({ ok: true });
  try {
    const owner = await pool.query('SELECT member_id FROM viewing_sessions WHERE id=$1', [sessionId]);
    if (!owner.rowCount || String(owner.rows[0].member_id) !== String(req.member.memberId)) return res.status(404).json({ error: 'Viewing session not found.' });
    const beforeQ=await pool.query('SELECT balance FROM wallets WHERE member_id=$1',[req.member.memberId]);const balanceBefore=beforeQ.rows[0]?.balance||0;
    await billViewingSession(sessionId);
    await pool.query("UPDATE viewing_sessions SET status='ended',ended_at=now(),ended_reason='member_left' WHERE id=$1 AND member_id=$2 AND status='active'", [sessionId, req.member.memberId]);
    const afterQ=await pool.query('SELECT balance FROM wallets WHERE member_id=$1',[req.member.memberId]);const sessionQ=await pool.query('SELECT provider,model_username FROM viewing_sessions WHERE id=$1',[sessionId]);
    await pool.query(`INSERT INTO member_activity_events(member_id,uid,event_type,provider,model_username,room_id,ip,user_agent,balance_before,balance_after,actor) VALUES($1,$2,'live_room_exit',$3,$4,$5,$6,$7,$8,$9,'member')`,[req.member.memberId,req.member.uid,sessionQ.rows[0]?.provider||'bongacash',sessionQ.rows[0]?.model_username||'',sessionId,ip(req),String(req.get('user-agent')||'').slice(0,500),balanceBefore,afterQ.rows[0]?.balance||balanceBefore]);
    res.json({ ok: true });
  } catch (error) { console.error('Stop viewing session failed:', error.message); res.status(503).json({ error: 'Could not close viewing session.' }); }
});

async function sweepViewingSessions() {
  const active = await pool.query("SELECT id FROM viewing_sessions WHERE status='active' ORDER BY started_at LIMIT 100");
  for (const row of active.rows) await billViewingSession(row.id).catch(error => console.error('Viewing billing tick failed:', error.message));
}

app.use((err,req,res,next)=>{console.error(err);res.status(400).json({error:'Request failed'})});
const port=Number(process.env.PORT||3000);init().then(()=>{setInterval(()=>sweepViewingSessions().catch(e=>console.error('Viewing billing sweep failed:',e.message)),5000).unref();server.listen(port,'0.0.0.0',()=>{console.log('SEX-CHAT V7 listening on '+port);if(currentBongaUrl())refreshBongaCash().catch(e=>console.error('BongaCash startup refresh failed:',e.message));if(currentChaturbateUrl())refreshChaturbate().catch(e=>console.error('Chaturbate startup refresh failed:',e.message));if(currentStripcashConfig().url)refreshStripcash().catch(e=>console.error('Stripchat / Stripcash startup refresh failed:',e.message));})}).catch(e=>{console.error('Database initialization failed:',e);process.exit(1)});
