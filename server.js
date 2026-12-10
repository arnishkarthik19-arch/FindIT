const express=require('express'),path=require('path'),fs=require('fs'),crypto=require('crypto');
const Database=require('better-sqlite3'),bcrypt=require('bcryptjs'),jwt=require('jsonwebtoken');
const multer=require('multer'),helmet=require('helmet'),rateLimit=require('express-rate-limit'),cookieParser=require('cookie-parser');

const PORT=process.env.PORT||3000, PROD=process.env.NODE_ENV==='production';
const DATA=path.join(__dirname,'data'), UP=path.join(__dirname,'uploads');
[DATA,UP].forEach(d=>fs.mkdirSync(d,{recursive:true}));
const sf=path.join(DATA,'.secret');
if(!process.env.JWT_SECRET&&!fs.existsSync(sf))fs.writeFileSync(sf,crypto.randomBytes(32).toString('hex'));
const SECRET=process.env.JWT_SECRET||fs.readFileSync(sf,'utf8');
const CATS=['Electronics','Clothing','Books & Stationery','Bags','Keys','Water Bottles','Sports Gear','Jewelry','ID & Cards','Other'];

/* ================= DATABASE ================= */
const db=new Database(path.join(DATA,'findit.db'));
db.pragma('journal_mode=WAL');db.pragma('foreign_keys=ON');
db.exec(`
CREATE TABLE IF NOT EXISTS schools(id INTEGER PRIMARY KEY,name TEXT NOT NULL,code TEXT UNIQUE NOT NULL,demo INTEGER DEFAULT 0,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,school_id INTEGER NOT NULL REFERENCES schools(id),name TEXT NOT NULL,email TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'student' CHECK(role IN('student','admin')),demo INTEGER DEFAULT 0,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS items(id INTEGER PRIMARY KEY,school_id INTEGER NOT NULL REFERENCES schools(id),type TEXT NOT NULL CHECK(type IN('lost','found')),title TEXT NOT NULL,category TEXT NOT NULL,
  description TEXT,date TEXT NOT NULL,location TEXT NOT NULL,image TEXT,hidden_detail TEXT,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN('pending','approved','rejected','returned')),
  user_id INTEGER NOT NULL REFERENCES users(id),demo INTEGER DEFAULT 0,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS claims(id INTEGER PRIMARY KEY,item_id INTEGER NOT NULL REFERENCES items(id),user_id INTEGER NOT NULL REFERENCES users(id),
  proof TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN('pending','approved','rejected')),created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS notifications(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),message TEXT NOT NULL,item_id INTEGER,
  read INTEGER DEFAULT 0,created_at TEXT DEFAULT CURRENT_TIMESTAMP);`);

/* ================= SCHOOL CODES ================= */
const ALPHA='ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const newCode=()=>{let c;do{c=Array.from(crypto.randomBytes(8),b=>ALPHA[b%32]).join('')}while(db.prepare('SELECT 1 FROM schools WHERE code=?').get(c));return c};
const showCode=c=>c.slice(0,4)+'-'+c.slice(4);
const normCode=s=>String(s||'').toUpperCase().replace(/[^A-Z0-9]/g,'');

/* ================= DEMO DATA (flagged demo=1) ================= */
if(!db.prepare('SELECT 1 FROM schools').get()){
  const h=p=>bcrypt.hashSync(p,10);
  const sid=db.prepare("INSERT INTO schools(name,code,demo) VALUES('Demo High School','DEMO2026',1)").run().lastInsertRowid;
  const U=db.prepare("INSERT INTO users(school_id,name,email,password_hash,role,demo) VALUES(?,?,?,?,?,1)");
  const admin=U.run(sid,'Demo Admin','admin@findit.demo',h(process.env.ADMIN_PASSWORD||'Admin@12345'),'admin').lastInsertRowid;
  const stu=U.run(sid,'Demo Student','student@findit.demo',h('Student@123'),'student').lastInsertRowid;
  const day=n=>new Date(Date.now()-n*864e5).toISOString().slice(0,10);
  const I=db.prepare("INSERT INTO items(school_id,type,title,category,description,date,location,status,user_id,hidden_detail,demo) VALUES(?,?,?,?,?,?,?,?,?,?,1)");
  [['found','Blue Steel Water Bottle','Water Bottles','Dented blue bottle with a sticker on the side.',1,'Gym changing room','approved',admin,'Sticker is a small yellow star'],
   ['lost','Blue Water Bottle','Water Bottles','Lost after PE. Has a sticker.',2,'Sports hall','approved',stu,null],
   ['found','Casio Calculator','Electronics','Scientific calculator, name scratched off the back.',3,'Room 204','approved',admin,'Initials "R.K." inside the battery cover'],
   ['found','Black Backpack','Bags','Black backpack with a keychain.',4,'Canteen','approved',admin,'Contains a green notebook'],
   ['lost','Maths Textbook (Grade 10)','Books & Stationery','Blue cover, my name on the first page.',5,'Library','approved',stu,null],
   ['found','House Key on Red Ribbon','Keys','Single brass key on a red ribbon.',6,'Main corridor','returned',admin,'Key has number 14 stamped'],
   ['lost','Grey Hoodie','Clothing','Size M, school logo on the chest.',0,'Bus stop','pending',stu,null]
  ].forEach(r=>I.run(sid,r[0],r[1],r[2],r[3],day(r[4]),r[5],r[6],r[7],r[8]));
  console.log('Seeded demo school. Code: DEMO-2026');
}

/* ================= SERVER SETUP ================= */
const app=express();
app.set('trust proxy',1);
app.use(helmet({contentSecurityPolicy:{directives:{defaultSrc:["'self'"],scriptSrc:["'self'"],styleSrc:["'self'"],imgSrc:["'self'","data:"],upgradeInsecureRequests:null}}}));
app.use(express.json({limit:'20kb'}));
app.use(cookieParser());
app.use('/uploads',express.static(UP,{setHeaders:r=>r.setHeader('X-Content-Type-Options','nosniff')}));
app.use('/api',rateLimit({windowMs:60000,limit:120}));
const authLimit=rateLimit({windowMs:15*60000,limit:20,message:{error:'Too many attempts. Try again in 15 minutes.'}});

const clean=(s,n)=>String(s??'').trim().slice(0,n);
const getUser=id=>{const u=db.prepare(`SELECT u.id,u.name,u.email,u.role,u.demo,u.school_id,s.name school_name,s.code FROM users u JOIN schools s ON s.id=u.school_id WHERE u.id=?`).get(id);
  if(!u)return null;u.school_code=u.role==='admin'?showCode(u.code):undefined;delete u.code;return u};
app.use((req,res,next)=>{try{req.user=getUser(jwt.verify(req.cookies.token,SECRET).id)}catch{req.user=null}next()});
const need=(q,r,n)=>q.user?n():r.status(401).json({error:'Please log in first.'});
const admin=(q,r,n)=>q.user?.role==='admin'?n():r.status(403).json({error:'Admins only.'});
const notify=(uid,msg,item)=>uid&&db.prepare('INSERT INTO notifications(user_id,message,item_id) VALUES(?,?,?)').run(uid,msg,item||null);
const pub=(i,u)=>{if(!i)return i;const o={...i,mine:!!u&&u.id===i.user_id};delete o.user_id;delete o.school_id;if(u?.role!=='admin')delete o.hidden_detail;return o};

/* ================= AUTH & SCHOOLS ================= */
const setCookie=(res,id)=>res.cookie('token',jwt.sign({id},SECRET,{expiresIn:'7d'}),{httpOnly:true,sameSite:'strict',secure:PROD,maxAge:6048e5});
function account(b){
  const name=clean(b.name,50),email=clean(b.email,100).toLowerCase(),pw=String(b.password||'');
  if(name.length<2)return{error:'Enter your name.'};
  if(!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email))return{error:'Enter a valid email.'};
  if(pw.length<8||pw.length>72)return{error:'Password must be 8–72 characters.'};
  if(db.prepare('SELECT 1 FROM users WHERE email=?').get(email))return{error:'That email is already registered.'};
  return{name,email,hash:bcrypt.hashSync(pw,10)};
}
app.post('/api/schools/register',authLimit,(req,res)=>{
  const sname=clean(req.body.school_name,80),a=account(req.body);
  if(sname.length<3)return res.status(400).json({error:'Enter your school name.'});
  if(a.error)return res.status(400).json({error:a.error});
  const id=db.transaction(()=>{
    const sid=db.prepare('INSERT INTO schools(name,code) VALUES(?,?)').run(sname,newCode()).lastInsertRowid;
    return db.prepare("INSERT INTO users(school_id,name,email,password_hash,role) VALUES(?,?,?,?,'admin')").run(sid,a.name,a.email,a.hash).lastInsertRowid})();
  setCookie(res,id);res.json(getUser(id));
});
app.post('/api/register',authLimit,(req,res)=>{
  const s=db.prepare('SELECT id FROM schools WHERE code=?').get(normCode(req.body.school_code));
  if(!s)return res.status(400).json({error:'That school code was not found. Ask your school admin for the code.'});
  const a=account(req.body);if(a.error)return res.status(400).json({error:a.error});
  const id=db.prepare("INSERT INTO users(school_id,name,email,password_hash,role) VALUES(?,?,?,?,'student')").run(s.id,a.name,a.email,a.hash).lastInsertRowid;
  setCookie(res,id);res.json(getUser(id));
});
app.post('/api/login',authLimit,(req,res)=>{
  const u=db.prepare('SELECT * FROM users WHERE email=?').get(clean(req.body.email,100).toLowerCase());
  if(!u||!bcrypt.compareSync(String(req.body.password||''),u.password_hash))return res.status(401).json({error:'Wrong email or password.'});
  setCookie(res,u.id);res.json(getUser(u.id));
});
app.post('/api/logout',(q,res)=>{res.clearCookie('token');res.json({ok:true})});
app.get('/api/me',(q,res)=>res.json(q.user));
app.get('/api/categories',(q,res)=>res.json(CATS));
app.post('/api/admin/school/code',need,admin,(req,res)=>{
  const c=newCode();db.prepare('UPDATE schools SET code=? WHERE id=?').run(c,req.user.school_id);res.json({code:showCode(c)});
});

/* ================= ITEMS (always limited to the user's school) ================= */
app.get('/api/stats',need,(req,res)=>{
  const c=w=>db.prepare(`SELECT COUNT(*) n FROM items WHERE school_id=? AND ${w}`).get(req.user.school_id).n;
  res.json({lost:c("type='lost' AND status='approved'"),found:c("type='found' AND status='approved'"),returned:c("status='returned'"),pending:c("status='pending'")});
});
app.get('/api/items',need,(req,res)=>{
  let sql="SELECT * FROM items WHERE school_id=? AND status IN('approved','returned')";const a=[req.user.school_id],f=req.query;
  if(f.q){sql+=" AND(title LIKE ? OR description LIKE ?)";a.push(`%${clean(f.q,60)}%`,`%${clean(f.q,60)}%`)}
  if(CATS.includes(f.category)){sql+=" AND category=?";a.push(f.category)}
  if(['lost','found'].includes(f.type)){sql+=" AND type=?";a.push(f.type)}
  if(/^\d{4}-\d\d-\d\d$/.test(f.from||'')){sql+=" AND date>=?";a.push(f.from)}
  if(/^\d{4}-\d\d-\d\d$/.test(f.to||'')){sql+=" AND date<=?";a.push(f.to)}
  sql+=" ORDER BY created_at DESC,id DESC LIMIT ?";a.push(Math.min(+f.limit||60,100));
  res.json(db.prepare(sql).all(...a).map(i=>pub(i,req.user)));
});
app.get('/api/items/:id',need,(req,res)=>{
  const u=req.user,i=db.prepare('SELECT * FROM items WHERE id=? AND school_id=?').get(+req.params.id,u.school_id);
  if(!i||!(['approved','returned'].includes(i.status)||u.role==='admin'||u.id===i.user_id))return res.status(404).json({error:'Item not found.'});
  const o=pub(i,u);
  o.my_claim=db.prepare('SELECT status FROM claims WHERE item_id=? AND user_id=? ORDER BY id DESC').get(i.id,u.id)?.status||null;
  res.json(o);
});

const EXT={'image/jpeg':'.jpg','image/png':'.png','image/webp':'.webp'};
const upload=multer({storage:multer.diskStorage({destination:UP,filename:(q,f,cb)=>cb(null,crypto.randomBytes(16).toString('hex')+EXT[f.mimetype])}),
  limits:{fileSize:3*1024*1024,files:1},fileFilter:(q,f,cb)=>cb(EXT[f.mimetype]?null:new Error('Only JPG, PNG or WebP images are allowed.'),!!EXT[f.mimetype])});

app.post('/api/items',need,upload.single('image'),(req,res)=>{
  const b=req.body,rm=()=>req.file&&fs.unlink(req.file.path,()=>{});
  const it={type:b.type,title:clean(b.title,100),category:b.category,description:clean(b.description,1000),date:clean(b.date,10),location:clean(b.location,100),hidden:clean(b.hidden_detail,300)};
  const err=!['lost','found'].includes(it.type)?'Invalid report type.':it.title.length<2?'Enter an item name.':!CATS.includes(it.category)?'Choose a category.'
    :!/^\d{4}-\d\d-\d\d$/.test(it.date)||it.date>new Date().toISOString().slice(0,10)?'Enter a valid date (not in the future).':it.location.length<2?'Enter a location.':null;
  if(err){rm();return res.status(400).json({error:err})}
  const id=db.prepare('INSERT INTO items(school_id,type,title,category,description,date,location,image,hidden_detail,user_id) VALUES(?,?,?,?,?,?,?,?,?,?)')
    .run(req.user.school_id,it.type,it.title,it.category,it.description,it.date,it.location,req.file?'/uploads/'+req.file.filename:null,it.type==='found'?it.hidden:null,req.user.id).lastInsertRowid;
  res.json({id,status:'pending'});
});

function findMatches(item){
  const w=item.title.toLowerCase().split(/\W+/).filter(x=>x.length>2);
  db.prepare("SELECT * FROM items WHERE school_id=? AND status='approved' AND type!=? AND category=? AND id!=?").all(item.school_id,item.type,item.category,item.id).forEach(o=>{
    const ow=o.title.toLowerCase().split(/\W+/);
    if(o.user_id!==item.user_id&&w.some(x=>ow.includes(x))){
      notify(item.user_id,`Possible match for your ${item.type} report: "${o.title}"`,o.id);
      notify(o.user_id,`Possible match for your ${o.type} report: "${item.title}"`,item.id);
    }
  });
}

app.post('/api/items/:id/claim',need,(req,res)=>{
  const i=db.prepare("SELECT * FROM items WHERE id=? AND school_id=? AND type='found' AND status='approved'").get(+req.params.id,req.user.school_id);
  const proof=clean(req.body.proof,600);
  if(!i)return res.status(404).json({error:'This item is not available to claim.'});
  if(i.user_id===req.user.id)return res.status(400).json({error:'You cannot claim an item you reported.'});
  if(proof.length<10)return res.status(400).json({error:'Describe something only the owner would know (at least 10 characters).'});
  if(db.prepare("SELECT 1 FROM claims WHERE item_id=? AND user_id=? AND status='pending'").get(i.id,req.user.id))return res.status(400).json({error:'You already have a pending claim for this item.'});
  db.prepare('INSERT INTO claims(item_id,user_id,proof) VALUES(?,?,?)').run(i.id,req.user.id,proof);
  notify(req.user.id,`Your claim for "${i.title}" was sent. An admin will verify it.`,i.id);
  res.json({ok:true});
});

app.get('/api/my',need,(req,res)=>res.json({
  items:db.prepare('SELECT * FROM items WHERE user_id=? ORDER BY id DESC').all(req.user.id).map(i=>pub(i,req.user)),
  claims:db.prepare('SELECT c.id,c.status,c.created_at,i.title,i.id item_id FROM claims c JOIN items i ON i.id=c.item_id WHERE c.user_id=? ORDER BY c.id DESC').all(req.user.id)}));
app.get('/api/notifications',need,(req,res)=>res.json(db.prepare('SELECT * FROM notifications WHERE user_id=? ORDER BY id DESC LIMIT 50').all(req.user.id)));
app.post('/api/notifications/read',need,(req,res)=>{db.prepare('UPDATE notifications SET read=1 WHERE user_id=?').run(req.user.id);res.json({ok:true})});

/* ================= SCHOOL ADMIN ================= */
app.get('/api/admin/items',need,admin,(req,res)=>{
  const s=['pending','approved'].includes(req.query.status)?req.query.status:'pending';
  res.json(db.prepare('SELECT i.*,u.name owner FROM items i JOIN users u ON u.id=i.user_id WHERE i.status=? AND i.school_id=? ORDER BY i.id DESC').all(s,req.user.school_id));
});
app.post('/api/admin/items/:id/:action',need,admin,(req,res)=>{
  const i=db.prepare('SELECT * FROM items WHERE id=? AND school_id=?').get(+req.params.id,req.user.school_id),a=req.params.action;
  if(!i)return res.status(404).json({error:'Not found.'});
  const rules={approve:['pending','approved'],reject:['pending','rejected'],return:['approved','returned']}[a];
  if(!rules||i.status!==rules[0])return res.status(400).json({error:'That action is not allowed for this item.'});
  db.prepare('UPDATE items SET status=? WHERE id=?').run(rules[1],i.id);
  notify(i.user_id,a==='approve'?`Your report "${i.title}" was approved and is now visible to your school.`:a==='reject'?`Your report "${i.title}" was not approved.`:`"${i.title}" was marked as returned.`,i.id);
  if(a==='approve')findMatches(i);
  res.json({ok:true});
});
app.get('/api/admin/claims',need,admin,(req,res)=>res.json(db.prepare(
  "SELECT c.*,i.title,i.description,i.hidden_detail,u.name,u.email FROM claims c JOIN items i ON i.id=c.item_id JOIN users u ON u.id=c.user_id WHERE c.status='pending' AND i.school_id=? ORDER BY c.id DESC").all(req.user.school_id)));
app.post('/api/admin/claims/:id/:action',need,admin,(req,res)=>{
  const c=db.prepare("SELECT c.* FROM claims c JOIN items i ON i.id=c.item_id WHERE c.id=? AND c.status='pending' AND i.school_id=?").get(+req.params.id,req.user.school_id),a=req.params.action;
  if(!c||!['approve','reject'].includes(a))return res.status(400).json({error:'Claim not found.'});
  const i=db.prepare('SELECT * FROM items WHERE id=?').get(c.item_id);
  db.prepare('UPDATE claims SET status=? WHERE id=?').run(a==='approve'?'approved':'rejected',c.id);
  if(a==='approve'){
    db.prepare("UPDATE items SET status='returned' WHERE id=?").run(i.id);
    db.prepare("UPDATE claims SET status='rejected' WHERE item_id=? AND status='pending'").run(i.id);
    notify(c.user_id,`Your claim for "${i.title}" is approved. Collect it from the school office and bring your student ID.`,i.id);
    notify(i.user_id,`"${i.title}" was returned to its owner. Thank you for reporting it!`,i.id);
  }else notify(c.user_id,`Your claim for "${i.title}" could not be verified.`,i.id);
  res.json({ok:true});
});

/* ================= FRONTEND: PAGE + CSS + JS (all served from this file) ================= */
const HTML=`<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>FindIt – School Lost &amp; Found</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'%3E%3Crect width='100' height='100' rx='22' fill='%230b1f3a'/%3E%3Ccircle cx='46' cy='46' r='18' fill='none' stroke='white' stroke-width='9'/%3E%3Cpath d='M60 60l20 20' stroke='white' stroke-width='9' stroke-linecap='round'/%3E%3C/svg%3E">
<link rel="stylesheet" href="/style.css">
</head><body>
<header class="top"><nav class="wrap nav" id="nav"></nav></header>
<main id="app"></main>
<footer class="foot"><div class="wrap">
<p><b>Stay safe:</b> never share your home address or phone number in a report. Items are handed over at the school office after an admin verifies your claim.</p>
<p class="muted">Privacy: each school's reports are visible only to people who joined with that school's code. We store only your name and email, and other students never see them. Hidden identifying details are visible to admins only. Items marked <span class="demo">Demo data</span> are samples for demonstration.</p>
</div></footer>
<script src="/app.js"></script>
</body></html>`;

const CSS=`:root{--navy:#0b1f3a;--navy2:#16325c;--blue:#2f5fa8;--bg:#f3f5f8;--card:#fff;--line:#e3e7ee;--txt:#14233b;--mute:#6a768a;--ok:#1d7a4f;--bad:#b3362f;--r:14px}
*{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--txt);font:16px/1.55 "Avenir Next",Avenir,"Segoe UI",system-ui,sans-serif;-webkit-font-smoothing:antialiased}
h1,h2,h3{font-family:"Iowan Old Style","Palatino Linotype",Georgia,serif;color:var(--navy);line-height:1.15;margin:0 0 .5em;letter-spacing:-.01em}
h1{font-size:clamp(1.9rem,4.5vw,2.8rem)}h2{font-size:1.5rem}h3{font-size:1.1rem}
a{color:var(--blue);text-decoration:none}a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible{outline:3px solid #8fb2e8;outline-offset:2px}
.wrap{max-width:1120px;margin:0 auto;padding:0 20px}section.wrap{padding-top:32px;padding-bottom:32px}
.muted{color:var(--mute)}.sm{font-size:.85rem}.mt{margin-top:12px}.mt2{margin-top:28px}
.top{background:var(--navy);position:sticky;top:0;z-index:20}
.nav{display:flex;align-items:center;gap:6px;height:62px;flex-wrap:wrap}
.brand{color:#fff;font:700 1.25rem Georgia,serif;display:flex;align-items:center;gap:10px}
.brand i{width:30px;height:30px;border-radius:9px;background:#fff;display:grid;place-items:center;font-style:normal;font-size:16px}
.sch{color:#9fb3d3;font-size:.85rem;margin:0 auto 0 8px}.spacer{margin-right:auto}
.nav a,.nav button.link{color:#cfd9ea;padding:8px 12px;border-radius:8px;background:none;border:0;font:inherit;cursor:pointer;transition:.2s}
.nav a.brand{padding:0}
.nav a:hover,.nav button.link:hover,.nav a.on{background:rgba(255,255,255,.12);color:#fff}.nav a.brand:hover{background:none}
.badge{background:#e8b04a;color:#2b1d00;border-radius:99px;font-size:.72rem;font-weight:700;padding:1px 7px;margin-left:4px}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;background:var(--navy);color:#fff;border:0;border-radius:10px;padding:11px 20px;font:600 .95rem inherit;font-family:inherit;cursor:pointer;transition:transform .15s,background .2s}
.btn:hover{background:var(--navy2);transform:translateY(-1px)}.btn:active{transform:none}.btn:disabled{opacity:.5;cursor:wait}
.btn.light{background:#fff;color:var(--navy);border:1px solid var(--line)}.btn.blue{background:#3d6bb3}.btn.ok{background:var(--ok)}.btn.bad{background:var(--bad)}.btn.sm{padding:7px 13px;font-size:.85rem}
.hero{background:linear-gradient(135deg,var(--navy),var(--navy2));color:#fff;border-radius:22px;padding:clamp(26px,5vw,52px);display:grid;gap:24px;grid-template-columns:1.3fr 1fr;align-items:center;animation:rise .6s ease both}
.hero h1{color:#fff}.hero p{color:#cfd9ea;max-width:46ch}.hero .row{display:flex;gap:10px;flex-wrap:wrap;margin-top:18px}
.stats{display:grid;grid-template-columns:1fr 1fr;gap:12px}.stats.one{grid-template-columns:1fr}
.stat{background:rgba(255,255,255,.09);border:1px solid rgba(255,255,255,.14);border-radius:var(--r);padding:16px}
.stat b{display:block;font:700 2rem Georgia,serif}.stat span{color:#cfd9ea;font-size:.85rem}.stat.step b{font-size:1.05rem}
@keyframes rise{from{opacity:0;transform:translateY(14px)}to{opacity:1;transform:none}}
.sec-h{display:flex;justify-content:space-between;align-items:end;margin:34px 0 14px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:18px}
.card{background:var(--card);border:1px solid var(--line);border-radius:var(--r);box-shadow:0 1px 2px rgba(11,31,58,.05)}
.item{display:block;color:inherit;overflow:hidden;transition:transform .25s,box-shadow .25s}
.item:hover{transform:translateY(-4px);box-shadow:0 14px 30px rgba(11,31,58,.12)}
.thumb{height:150px;background:#e8edf5;display:grid;place-items:center;font-size:3rem;position:relative}.thumb img{width:100%;height:100%;object-fit:cover}
.tag{position:absolute;top:10px;left:10px;border-radius:99px;padding:2px 11px;font-size:.78rem;font-weight:700;color:#fff;text-transform:capitalize}
.tag.lost{background:var(--bad)}.tag.found{background:var(--ok)}
.item .body{padding:14px 16px}.item h3{margin-bottom:4px}.item p{margin:2px 0}
.demo{background:#fff3d6;color:#7a5600;border-radius:6px;padding:1px 7px;font-size:.72rem;font-weight:600}
.ok{color:var(--ok)}.pill{border-radius:99px;padding:2px 10px;font-size:.8rem;font-weight:600;background:#e7ecf4;color:var(--navy)}
.pill.approved,.pill.returned{background:#dff3e8;color:var(--ok)}.pill.rejected{background:#f8e0de;color:var(--bad)}.pill.pending{background:#fff3d6;color:#7a5600}
form.card,.panel{padding:22px}.form{max-width:640px;margin:auto}
label{display:block;font-weight:600;font-size:.9rem;margin:14px 0 5px}
input,select,textarea{width:100%;padding:11px 13px;border:1px solid #cfd6e2;border-radius:10px;font:inherit;background:#fff;color:var(--txt)}
textarea{min-height:100px;resize:vertical}
.code{font:700 1.7rem ui-monospace,Menlo,Consolas,monospace;letter-spacing:.14em;background:#eaf1fb;color:var(--navy);padding:10px 18px;border-radius:10px;display:inline-block}
.filters{display:grid;grid-template-columns:2fr 1fr 1.3fr 1fr 1fr;gap:10px;padding:14px;margin-bottom:20px}.filters label{margin:0 0 3px;font-size:.78rem}
.detail{display:grid;grid-template-columns:1fr 1fr;gap:26px}.detail .big{border-radius:var(--r);overflow:hidden;background:#e8edf5;min-height:260px;display:grid;place-items:center;font-size:5rem}.detail .big img{width:100%}
dl{display:grid;grid-template-columns:110px 1fr;gap:8px 12px;margin:16px 0}dt{color:var(--mute)}dd{margin:0}
.notice{background:#eaf1fb;border:1px solid #cddcf3;border-radius:10px;padding:12px 14px;font-size:.9rem;margin:14px 0}
.err-box{background:#f8e0de;color:var(--bad);padding:12px 14px;border-radius:10px}
.tabs{display:flex;gap:6px;margin-bottom:18px;flex-wrap:wrap}.tabs button{border:1px solid var(--line);background:#fff;border-radius:99px;padding:7px 16px;font:inherit;cursor:pointer}.tabs button.on{background:var(--navy);color:#fff}
.row-card{display:flex;gap:16px;justify-content:space-between;align-items:center;flex-wrap:wrap;padding:16px;margin-bottom:12px}.row-card .acts{display:flex;gap:8px;flex-wrap:wrap}
.note{padding:14px 16px;margin-bottom:10px;border-left:4px solid var(--line)}.note.new{border-left-color:#e8b04a}
.toast{position:fixed;bottom:22px;left:50%;transform:translateX(-50%);background:var(--navy);color:#fff;padding:12px 20px;border-radius:10px;z-index:50;animation:rise .3s;box-shadow:0 10px 30px rgba(0,0,0,.25)}.toast.err{background:var(--bad)}
.loading{padding:60px;text-align:center;color:var(--mute)}
.foot{border-top:1px solid var(--line);margin-top:40px;padding:22px 0;font-size:.85rem}
@media(max-width:820px){.hero,.detail{grid-template-columns:1fr}.filters{grid-template-columns:1fr 1fr}.filters>:first-child{grid-column:1/-1}}
@media(max-width:520px){.nav{height:auto;padding:10px 20px}}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}`;

// This function runs in the BROWSER. The server sends its source text to the page as /app.js
function client(){
const $=s=>document.querySelector(s),app=$('#app');
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const ICON={Electronics:'💻',Clothing:'🧥','Books & Stationery':'📚',Bags:'🎒',Keys:'🔑','Water Bottles':'🧴','Sports Gear':'⚽',Jewelry:'💍','ID & Cards':'🪪',Other:'📦'};
const fmt=d=>new Date(d.length===10?d+'T00:00':d.replace(' ','T')+'Z').toLocaleDateString(undefined,{day:'numeric',month:'short',year:'numeric'});
const today=()=>new Date().toISOString().slice(0,10);
let me=null,cats=[],unread=0;

function toast(m,err){const t=document.createElement('div');t.className='toast'+(err?' err':'');t.textContent=m;document.body.append(t);setTimeout(()=>t.remove(),3500)}
async function api(url,o={}){
  if(o.json){o.headers={'Content-Type':'application/json'};o.body=JSON.stringify(o.json);o.method=o.method||'POST'}
  const r=await fetch(url,{credentials:'same-origin',...o}),d=await r.json().catch(()=>({}));
  if(!r.ok)throw new Error(d.error||'Request failed');return d}
function busy(fn){return async e=>{e.preventDefault();const b=e.target.querySelector('button[type=submit]');if(b)b.disabled=true;try{await fn(e)}catch(x){toast(x.message,true)}finally{if(b)b.disabled=false}}}

async function refreshMe(){
  me=await api('/api/me');unread=0;
  if(me){const n=await api('/api/notifications');unread=n.filter(x=>!x.read).length}
  const h=location.hash||'#/',on=p=>h.startsWith(p)?'on':'';
  $('#nav').innerHTML=`<a class="brand${me?'':' spacer'}" href="#/"><i>🔍</i>FindIt</a>
   ${me?`<span class="sch">${esc(me.school_name)}</span>
   <a class="${on('#/browse')}" href="#/browse">Browse</a>
   <a class="${on('#/report/lost')}" href="#/report/lost">Report lost</a><a class="${on('#/report/found')}" href="#/report/found">Report found</a>
   ${me.role==='admin'?`<a class="${on('#/admin')}" href="#/admin">Admin</a>`:''}
   <a class="${on('#/notifications')}" href="#/notifications">Alerts${unread?`<span class="badge">${unread}</span>`:''}</a>
   <a class="${on('#/account')}" href="#/account">${esc(me.name.split(' ')[0])}</a><button class="link" data-act="logout">Log out</button>`
   :`<a class="${on('#/login')}" href="#/login">Log in</a><a class="${on('#/register')}" href="#/register">Join with code</a><a class="${on('#/school-register')}" href="#/school-register">Register school</a>`}`;
}
document.addEventListener('click',async e=>{
  if(e.target.dataset.act==='logout'){await api('/api/logout',{method:'POST'});location.hash='#/';await refreshMe();toast('Logged out.')}
});

const card=i=>`<a class="card item" href="#/item/${i.id}"><div class="thumb">${i.image?`<img src="${esc(i.image)}" alt="${esc(i.title)}" loading="lazy">`:ICON[i.category]||'📦'}<span class="tag ${i.type}">${i.type}</span></div>
 <div class="body"><h3>${esc(i.title)}</h3><p class="muted sm">${esc(i.category)} · ${esc(i.location)}</p>
 <p class="muted sm">${fmt(i.date)} ${i.status==='returned'?'<b class="ok">Returned</b>':''} ${i.demo?'<span class="demo">Demo data</span>':''}</p></div></a>`;

async function home(){
  if(!me){
    app.innerHTML=`<section class="wrap"><div class="hero"><div><h1>One place for your school's lost property.</h1>
    <p>Every school gets its own private space. Students join with a school code, and admins verify every claim before an item is returned.</p>
    <div class="row"><a class="btn light" href="#/school-register">Register your school</a><a class="btn blue" href="#/register">Join with a school code</a></div>
    <p class="sm">Want to look around first? <a class="demo" href="#/register">Demo code: DEMO-2026</a></p></div>
    <div class="stats one"><div class="stat step"><b>1. A school registers</b><span>The admin gets a unique school code.</span></div>
    <div class="stat step"><b>2. Students join</b><span>They sign up with the code and see only their own school.</span></div>
    <div class="stat step"><b>3. Items go home</b><span>Report, match, claim, verify, return.</span></div></div></div></section>`;return}
  const [s,items]=await Promise.all([api('/api/stats'),api('/api/items?limit=8')]);
  app.innerHTML=`<section class="wrap"><div class="hero"><div><h1>Lost something at ${esc(me.school_name)}? Let's find it.</h1>
  <p>Report what you lost, list what you found, and get alerted when the two might match.</p>
  <div class="row"><a class="btn light" href="#/report/lost">I lost something</a><a class="btn blue" href="#/report/found">I found something</a></div></div>
  <div class="stats"><div class="stat"><b>${s.lost}</b><span>Items reported lost</span></div><div class="stat"><b>${s.found}</b><span>Items waiting to be claimed</span></div>
  <div class="stat"><b>${s.returned}</b><span>Returned to owners</span></div><div class="stat"><b>${s.pending}</b><span>Reports under review</span></div></div></div>
  <div class="sec-h"><h2>Recently reported</h2><a href="#/browse">See all</a></div>
  <div class="grid">${items.map(card).join('')||'<p class="muted">No reports yet. Be the first to report an item.</p>'}</div></section>`;
}

async function browse(){
  if(!me){location.hash='#/login';return}
  cats=cats.length?cats:await api('/api/categories');
  app.innerHTML=`<section class="wrap"><h1>Browse items</h1><form id="f" class="card filters">
  <div><label for="q">Item name</label><input id="q" name="q" placeholder="e.g. calculator" maxlength="60"></div>
  <div><label for="t">Type</label><select id="t" name="type"><option value="">All</option><option value="lost">Lost</option><option value="found">Found</option></select></div>
  <div><label for="c">Category</label><select id="c" name="category"><option value="">All</option>${cats.map(c=>`<option>${esc(c)}</option>`).join('')}</select></div>
  <div><label for="a">From</label><input id="a" type="date" name="from" max="${today()}"></div><div><label for="b">To</label><input id="b" type="date" name="to" max="${today()}"></div></form>
  <div id="grid" class="grid"></div></section>`;
  let tm;const load=async()=>{
    const p=new URLSearchParams(new FormData($('#f')));[...p.keys()].forEach(k=>!p.get(k)&&p.delete(k));
    const items=await api('/api/items?'+p);$('#grid').innerHTML=items.map(card).join('')||'<p class="muted">No items match your filters. Try fewer filters, or report your item.</p>'};
  $('#f').addEventListener('input',()=>{clearTimeout(tm);tm=setTimeout(()=>load().catch(x=>toast(x.message,true)),250)});
  $('#f').addEventListener('submit',e=>e.preventDefault());load();
}

async function item([,id]){
  if(!me){location.hash='#/login';return}
  const i=await api('/api/items/'+id),isAdmin=me.role==='admin';
  const canClaim=i.type==='found'&&i.status==='approved'&&!i.mine&&i.my_claim!=='pending';
  app.innerHTML=`<section class="wrap"><p><a href="#/browse">← Back to browse</a></p><div class="detail">
  <div class="big">${i.image?`<img src="${esc(i.image)}" alt="${esc(i.title)}">`:ICON[i.category]||'📦'}</div>
  <div><span class="pill ${i.status}">${i.status}</span> <span class="pill">${i.type}</span> ${i.demo?'<span class="demo">Demo data</span>':''}
  <h1 class="mt">${esc(i.title)}</h1><p>${esc(i.description)||'<span class="muted">No description.</span>'}</p>
  <dl><dt>Category</dt><dd>${esc(i.category)}</dd><dt>Date</dt><dd>${fmt(i.date)}</dd><dt>Location</dt><dd>${esc(i.location)}</dd>
  ${isAdmin&&i.hidden_detail?`<dt>Hidden detail</dt><dd>${esc(i.hidden_detail)} <span class="muted sm">(admin only)</span></dd>`:''}</dl>
  ${i.status==='pending'?'<div class="notice">This report is waiting for admin approval and is only visible to you and admins.</div>':''}
  ${i.type==='lost'&&i.status==='approved'?'<div class="notice">Did you find this? Use <a href="#/report/found">Report found</a>. The owner is alerted if it matches.</div>':''}
  ${i.my_claim==='pending'?'<div class="notice">Your claim is pending admin verification.</div>':''}
  ${canClaim?`<form id="claim" class="card"><h3>Is this yours?</h3><p class="muted sm">Describe something only the owner would know (marks, contents, stickers). Do not include phone numbers or addresses.</p>
   <textarea name="proof" required minlength="10" maxlength="600" aria-label="Proof of ownership"></textarea><p></p><button class="btn" type="submit">Send claim request</button></form>`:''}
  ${isAdmin&&i.status==='pending'?'<p><button class="btn ok" data-a="approve">Approve</button> <button class="btn bad" data-a="reject">Reject</button></p>':''}
  ${isAdmin&&i.status==='approved'?'<p><button class="btn ok" data-a="return">Mark as returned</button></p>':''}
  </div></div></section>`;
  $('#claim')?.addEventListener('submit',busy(async e=>{await api(`/api/items/${id}/claim`,{json:{proof:e.target.proof.value}});toast('Claim sent for verification.');await refreshMe();item([0,id])}));
  app.querySelectorAll('[data-a]').forEach(b=>b.addEventListener('click',async()=>{try{await api(`/api/admin/items/${id}/${b.dataset.a}`,{method:'POST'});toast('Done.');item([0,id])}catch(x){toast(x.message,true)}}));
}

async function report([,type]){
  if(!me){location.hash='#/login';return toast('Please log in to report an item.',true)}
  cats=cats.length?cats:await api('/api/categories');const found=type==='found';
  app.innerHTML=`<section class="wrap"><form id="r" class="card form" enctype="multipart/form-data"><h1>Report ${type} item</h1>
  <p class="muted">Reports are reviewed by your school admin before other students can see them.</p>
  <label for="t">Item name</label><input id="t" name="title" required minlength="2" maxlength="100">
  <label for="c">Category</label><select id="c" name="category" required><option value="">Choose…</option>${cats.map(c=>`<option>${esc(c)}</option>`).join('')}</select>
  <label for="d">Description</label><textarea id="d" name="description" maxlength="1000" placeholder="Colour, brand, marks, size…"></textarea>
  <label for="dt">Date ${found?'found':'lost'}</label><input id="dt" type="date" name="date" required max="${today()}" value="${today()}">
  <label for="l">Where ${found?'found':'lost'}?</label><input id="l" name="location" required maxlength="100" placeholder="e.g. Library, Room 12">
  ${found?`<label for="im">Photo (JPG, PNG or WebP, max 3 MB)</label><input id="im" type="file" name="image" accept="image/jpeg,image/png,image/webp">
  <label for="h">Hidden detail for verification</label><input id="h" name="hidden_detail" maxlength="300" placeholder="Something only the owner would know"><p class="muted sm">Only admins can see this. It is used to check claims.</p>
  <div class="notice">Please hand the item to the school office after reporting it.</div>`:''}
  <p><button class="btn" type="submit">Submit report</button></p></form></section>`;
  $('#r').addEventListener('submit',busy(async e=>{
    const fd=new FormData(e.target);fd.append('type',type);
    const f=e.target.image?.files[0];if(f&&f.size>3*1024*1024)throw new Error('Image must be under 3 MB.');
    await api('/api/items',{method:'POST',body:fd});toast('Report submitted for review.');location.hash='#/account'}));
}

async function account(){
  if(!me){location.hash='#/login';return}
  const d=await api('/api/my');
  app.innerHTML=`<section class="wrap"><h1>Hello, ${esc(me.name)}</h1><p class="muted">${esc(me.email)} · ${esc(me.school_name)} (your email is only visible to you and your school admin)</p>
  <h2>My reports</h2>${d.items.map(i=>`<div class="card row-card"><div><a href="#/item/${i.id}"><b>${esc(i.title)}</b></a> <span class="pill">${i.type}</span>
  ${i.demo?'<span class="demo">Demo data</span>':''}<br><span class="muted sm">${fmt(i.date)} · ${esc(i.location)}</span></div><span class="pill ${i.status}">${i.status}</span></div>`).join('')||'<p class="muted">You have no reports yet.</p>'}
  <h2 class="mt2">My claims</h2>${d.claims.map(c=>`<div class="card row-card"><a href="#/item/${c.item_id}">${esc(c.title)}</a><span class="pill ${c.status}">${c.status}</span></div>`).join('')||'<p class="muted">No claims yet.</p>'}</section>`;
}

async function notifs(){
  if(!me){location.hash='#/login';return}
  const n=await api('/api/notifications');
  app.innerHTML=`<section class="wrap"><h1>Notifications</h1>${n.map(x=>`<div class="card note ${x.read?'':'new'}">${x.item_id?`<a href="#/item/${x.item_id}">${esc(x.message)}</a>`:esc(x.message)}<br><span class="muted sm">${fmt(x.created_at)}</span></div>`).join('')||'<p class="muted">Nothing yet. You will be alerted here about possible matches and claim updates.</p>'}</section>`;
  if(unread){await api('/api/notifications/read',{method:'POST'});unread=0;refreshMe()}
}

async function adminView(){
  if(me?.role!=='admin'){app.innerHTML='<section class="wrap"><p class="err-box">Admins only.</p></section>';return}
  let tab=location.hash.endsWith('/school')?'school':'pending';
  const draw=async()=>{
    const L=$('#list');
    if(tab==='school'){
      L.innerHTML=`<div class="card panel"><h2>${esc(me.school_name)}</h2><p>Share this code with your students. Only people with the code can join your school.</p>
      <p><span class="code">${esc(me.school_code)}</span></p><p><button class="btn" data-s="copy">Copy code</button> <button class="btn light" data-s="regen">Generate new code</button></p>
      <p class="muted sm">A new code stops the old one from working for new sign-ups. Students who already joined are not affected.</p></div>`;return}
    const list=tab==='claims'?await api('/api/admin/claims'):await api('/api/admin/items?status='+tab);
    L.innerHTML=list.map(x=>tab==='claims'?`<div class="card row-card"><div><b>${esc(x.title)}</b><br>Claimant: ${esc(x.name)} (${esc(x.email)})<br>
      <span class="sm">Proof given: ${esc(x.proof)}</span><br><span class="sm muted">Hidden detail on file: ${esc(x.hidden_detail)||'none'}</span></div>
      <div class="acts"><button class="btn ok sm" data-c="approve" data-id="${x.id}">Approve &amp; mark returned</button><button class="btn bad sm" data-c="reject" data-id="${x.id}">Reject</button></div></div>`
     :`<div class="card row-card"><div><a href="#/item/${x.id}"><b>${esc(x.title)}</b></a> <span class="pill">${x.type}</span> ${x.demo?'<span class="demo">Demo data</span>':''}<br>
      <span class="sm muted">${esc(x.category)} · ${esc(x.location)} · by ${esc(x.owner)}</span></div><div class="acts">
      ${tab==='pending'?`<button class="btn ok sm" data-i="approve" data-id="${x.id}">Approve</button><button class="btn bad sm" data-i="reject" data-id="${x.id}">Reject</button>`
      :`<button class="btn ok sm" data-i="return" data-id="${x.id}">Mark returned</button>`}</div></div>`).join('')||'<p class="muted">Nothing here.</p>';
  };
  const T=[['pending','Pending reports'],['claims','Claim requests'],['approved','Active items'],['school','School code']];
  app.innerHTML=`<section class="wrap"><h1>Admin dashboard</h1><div class="tabs" id="tabs">${T.map(([k,v])=>`<button data-t="${k}" class="${k===tab?'on':''}">${v}</button>`).join('')}</div><div id="list"></div></section>`;
  $('#tabs').addEventListener('click',e=>{if(e.target.dataset.t){tab=e.target.dataset.t;$('#tabs .on').classList.remove('on');e.target.classList.add('on');draw()}});
  $('#list').addEventListener('click',async e=>{const b=e.target.closest('button');if(!b)return;
    try{
      if(b.dataset.s==='copy'){try{await navigator.clipboard.writeText(me.school_code);toast('Code copied.')}catch{toast('Select the code and copy it manually.',true)}return}
      if(b.dataset.s==='regen'){const r=await api('/api/admin/school/code',{method:'POST'});me.school_code=r.code;toast('New code created.');draw();return}
      await api(b.dataset.c?`/api/admin/claims/${b.dataset.id}/${b.dataset.c}`:`/api/admin/items/${b.dataset.id}/${b.dataset.i}`,{method:'POST'});toast('Updated.');draw()
    }catch(x){toast(x.message,true)}});
  draw();
}

function schoolRegister(){
  app.innerHTML=`<section class="wrap"><form id="s" class="card form"><h1>Register your school</h1>
  <p class="muted">You become the school admin. You'll get a code to share with your students.</p>
  <label for="sn">School name</label><input id="sn" name="school_name" required minlength="3" maxlength="80">
  <label for="n">Your name</label><input id="n" name="name" required maxlength="50" autocomplete="name">
  <label for="e">Your email</label><input id="e" type="email" name="email" required autocomplete="email">
  <label for="p">Password (8+ characters)</label><input id="p" type="password" name="password" required minlength="8" autocomplete="new-password">
  <p><button class="btn" type="submit">Register school</button></p><p class="muted sm">Students? <a href="#/register">Join with your school's code</a></p></form></section>`;
  $('#s').addEventListener('submit',busy(async e=>{await api('/api/schools/register',{json:Object.fromEntries(new FormData(e.target))});toast('School registered. Here is your code.');location.hash='#/admin/school'}));
}

function authView([,mode]){
  const reg=mode==='register';
  app.innerHTML=`<section class="wrap"><form id="a" class="card form"><h1>${reg?'Join your school':'Log in'}</h1>
  ${reg?'<label for="sc">School code</label><input id="sc" name="school_code" required maxlength="12" placeholder="XXXX-XXXX" autocomplete="off"><label for="n">Full name</label><input id="n" name="name" required maxlength="50" autocomplete="name">':''}
  <label for="e">Email</label><input id="e" type="email" name="email" required autocomplete="email">
  <label for="p">Password ${reg?'(8+ characters)':''}</label><input id="p" type="password" name="password" required minlength="${reg?8:1}" autocomplete="${reg?'new-password':'current-password'}">
  <p><button class="btn" type="submit">${reg?'Create account':'Log in'}</button></p>
  <p class="muted sm">${reg?'Have an account? <a href="#/login">Log in</a> · School admin? <a href="#/school-register">Register your school</a>':'New here? <a href="#/register">Join with a school code</a> · <a href="#/school-register">Register your school</a>'}</p>
  <div class="notice"><b>Demo data</b> (Demo High School)<br>School code: DEMO-2026<br>Admin: admin@findit.demo / Admin@12345<br>Student: student@findit.demo / Student@123</div></form></section>`;
  $('#a').addEventListener('submit',busy(async e=>{await api(reg?'/api/register':'/api/login',{json:Object.fromEntries(new FormData(e.target))});await refreshMe();toast('Welcome to FindIt!');location.hash='#/'}));
}

const routes=[[/^#\/?$/,home],[/^#\/browse/,browse],[/^#\/item\/(\d+)/,item],[/^#\/report\/(lost|found)/,report],[/^#\/account/,account],[/^#\/admin/,adminView],[/^#\/notifications/,notifs],[/^#\/school-register/,schoolRegister],[/^#\/(login|register)/,authView]];
async function route(){
  const h=location.hash||'#/';await refreshMe().catch(()=>{});
  for(const[r,f]of routes){const m=h.match(r);if(m){app.innerHTML='<div class="loading">Loading…</div>';
    try{await f(m)}catch(e){app.innerHTML=`<section class="wrap"><p class="err-box">${esc(e.message)}</p></section>`}window.scrollTo(0,0);return}}
  location.hash='#/';
}
addEventListener('hashchange',route);route();
}

app.get('/',(q,r)=>r.type('html').send(HTML));
app.get('/style.css',(q,r)=>r.type('css').send(CSS));
app.get('/app.js',(q,r)=>r.type('js').send('('+client.toString()+')();'));

app.use('/api',(q,r)=>r.status(404).json({error:'Not found.'}));
app.use((err,q,r,n)=>r.status(400).json({error:err.code==='LIMIT_FILE_SIZE'?'Image must be under 3 MB.':err.message||'Something went wrong.'}));
app.listen(PORT,()=>console.log(`FindIt running at http://localhost:${PORT}`));