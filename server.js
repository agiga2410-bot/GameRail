const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const bcrypt = require("bcryptjs");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const Database = require("better-sqlite3");

const app = express();
app.set("trust proxy", 1);
const PORT = process.env.PORT || 3000;
const DATA = process.env.DATA_DIR || path.join(__dirname, "data");
const UPLOADS = path.join(DATA, "uploads");
fs.mkdirSync(UPLOADS, { recursive: true });
const db = new Database(path.join(DATA, "gamerails.sqlite"));
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
 password_hash TEXT NOT NULL, bio TEXT DEFAULT '', created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS posts (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
 title TEXT NOT NULL, game TEXT NOT NULL, description TEXT DEFAULT '',
 image TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS likes (
 user_id INTEGER NOT NULL, post_id INTEGER NOT NULL, PRIMARY KEY(user_id,post_id)
);
CREATE TABLE IF NOT EXISTS comments (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
 post_id INTEGER NOT NULL, body TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS reports (
 id INTEGER PRIMARY KEY AUTOINCREMENT, post_id INTEGER NOT NULL,
 reporter_id INTEGER NOT NULL, reason TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'open', created_at TEXT DEFAULT CURRENT_TIMESTAMP,
 UNIQUE(post_id, reporter_id)
);
`);

// Backwards-compatible migration for an existing SQLite database.
const columns = db.prepare("PRAGMA table_info(users)").all().map(c => c.name);
if (!columns.includes("bio")) db.exec("ALTER TABLE users ADD COLUMN bio TEXT DEFAULT ''");
// New uploads require moderator approval. Existing posts remain published.
const postColumns = db.prepare("PRAGMA table_info(posts)").all().map(c => c.name);
if (!postColumns.includes("status")) db.exec("ALTER TABLE posts ADD COLUMN status TEXT NOT NULL DEFAULT 'approved'");


app.use(express.json({limit:"1mb"}));
app.use(express.urlencoded({extended:false}));
app.use(session({
 secret: process.env.SESSION_SECRET || "change-this-secret-before-deploying",
 resave:false, saveUninitialized:false,
 store:new SQLiteStore({db:"sessions.sqlite",dir:DATA}),
 cookie:{httpOnly:true,sameSite:"lax",secure:process.env.NODE_ENV==="production",maxAge:7*24*60*60*1000}
}));
app.use("/uploads", express.static(UPLOADS, {maxAge:"7d"}));
app.use(express.static(path.join(__dirname,"public")));

const upload = multer({
 storage:multer.diskStorage({
  destination:(req,file,cb)=>cb(null,UPLOADS),
  filename:(req,file,cb)=>cb(null,crypto.randomUUID()+path.extname(file.originalname).toLowerCase())
 }),
 limits:{fileSize:40*1024*1024},
 fileFilter:(req,file,cb)=>cb(null,/^image\/(jpeg|png|webp|gif)$/.test(file.mimetype))
});
const publicUser = u => ({id:u.id,username:u.username,bio:u.bio||"",created_at:u.created_at,admin:u.username.toLowerCase()===(process.env.ADMIN_USERNAME||"").trim().toLowerCase()});
const currentUser = req => req.session.userId ? db.prepare("SELECT * FROM users WHERE id=?").get(req.session.userId) : null;
const requireAuth = (req,res,next)=> currentUser(req) ? next() : res.status(401).json({error:"Сначала войдите в аккаунт"});
const requireAdmin = (req,res,next)=> {
 const u=currentUser(req);
 if(!u) return res.status(401).json({error:"Сначала войдите в аккаунт"});
 if(!process.env.ADMIN_USERNAME || u.username.toLowerCase()!==process.env.ADMIN_USERNAME.trim().toLowerCase())
  return res.status(403).json({error:"Доступ только для администратора"});
 next();
};
function postShape(p, uid) {
 return {...p, liked:!!db.prepare("SELECT 1 FROM likes WHERE user_id=? AND post_id=?").get(uid||-1,p.id),
 likes:db.prepare("SELECT count(*) n FROM likes WHERE post_id=?").get(p.id).n,
 comments:db.prepare("SELECT count(*) n FROM comments WHERE post_id=?").get(p.id).n};
}
function deletePost(id) {
 const p=db.prepare("SELECT * FROM posts WHERE id=?").get(id);
 if(!p) return false;
 db.prepare("DELETE FROM likes WHERE post_id=?").run(id);
 db.prepare("DELETE FROM comments WHERE post_id=?").run(id);
 db.prepare("DELETE FROM reports WHERE post_id=?").run(id);
 db.prepare("DELETE FROM posts WHERE id=?").run(id);
 const file=path.join(UPLOADS,path.basename(p.image));
 if(fs.existsSync(file)) fs.unlinkSync(file);
 return true;
}

app.get("/api/me",(req,res)=>{const u=currentUser(req);res.json({user:u?publicUser(u):null})});
app.post("/api/register",async(req,res)=>{
 const username=String(req.body.username||"").trim(), password=String(req.body.password||"");
 if(!/^[a-zA-Z0-9_]{3,20}$/.test(username)) return res.status(400).json({error:"Ник: 3–20 символов, латиница, цифры и _"});
 if(password.length<8) return res.status(400).json({error:"Пароль должен содержать минимум 8 символов"});
 try {
  const hash=await bcrypt.hash(password,12);
  const info=db.prepare("INSERT INTO users(username,password_hash) VALUES(?,?)").run(username,hash);
  req.session.userId=info.lastInsertRowid;
  res.json({user:publicUser(db.prepare("SELECT * FROM users WHERE id=?").get(info.lastInsertRowid))});
 } catch(e){res.status(409).json({error:"Такой ник уже занят"})}
});
app.post("/api/login",async(req,res)=>{
 const u=db.prepare("SELECT * FROM users WHERE username=?").get(String(req.body.username||"").trim());
 if(!u||!await bcrypt.compare(String(req.body.password||""),u.password_hash)) return res.status(401).json({error:"Неверный ник или пароль"});
 req.session.userId=u.id;res.json({user:publicUser(u)});
});
app.post("/api/logout",(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get("/api/posts",(req,res)=>{
 const uid=currentUser(req)?.id||null, q=String(req.query.q||"").slice(0,100), game=String(req.query.game||"").slice(0,60), sort=req.query.sort==="old"?"ASC":"DESC";
 const rows=db.prepare(`SELECT p.*,u.username FROM posts p JOIN users u ON u.id=p.user_id
 WHERE p.status='approved'
 AND (?='' OR p.title LIKE ? OR p.game LIKE ? OR p.description LIKE ? OR u.username LIKE ?)
 AND (?='' OR p.game=?) ORDER BY p.created_at ${sort},p.id ${sort} LIMIT 100`)
 .all(q,`%${q}%`,`%${q}%`,`%${q}%`,`%${q}%`,game,game);
 res.json({posts:rows.map(p=>postShape(p,uid)),games:db.prepare("SELECT DISTINCT game FROM posts ORDER BY game").all().map(x=>x.game)});
});
app.get("/api/my/posts",requireAuth,(req,res)=>{
 const rows=db.prepare("SELECT p.*,u.username FROM posts p JOIN users u ON u.id=p.user_id WHERE p.user_id=? ORDER BY p.created_at DESC,p.id DESC").all(req.session.userId);
 res.json({posts:rows.map(p=>postShape(p,req.session.userId))});
});
app.get("/api/admin/submissions",requireAdmin,(req,res)=>{
 const rows=db.prepare("SELECT p.*,u.username FROM posts p JOIN users u ON u.id=p.user_id WHERE p.status='pending' ORDER BY p.created_at ASC,p.id ASC").all();
 res.json({posts:rows});
});
app.post("/api/admin/posts/:id/approve",requireAdmin,(req,res)=>{
 const id=Number(req.params.id), p=db.prepare("SELECT id,status FROM posts WHERE id=?").get(id);
 if(!p||p.status!=="pending")return res.status(404).json({error:"Заявка не найдена"});
 db.prepare("UPDATE posts SET status='approved' WHERE id=?").run(id);
 res.json({ok:true});
});
app.post("/api/admin/posts/:id/reject",requireAdmin,(req,res)=>{
 // Rejection is final: delete database row, related data, and uploaded image.
 if(!deletePost(Number(req.params.id)))return res.status(404).json({error:"Заявка не найдена"});
 res.json({ok:true});
});
app.post("/api/posts",requireAuth,(req,res)=>{
 upload.single("image")(req,res,(err)=>{
  if(err) return res.status(400).json({error:err.code==="LIMIT_FILE_SIZE"?"Фотография слишком большая. Максимум 40 МБ.":err.message});
  if(!req.file)return res.status(400).json({error:"Загрузите изображение JPG, PNG, WEBP или GIF"});
  const title=String(req.body.title||"").trim(),game=String(req.body.game||"").trim(),description=String(req.body.description||"").trim();
  if(!title||!game||title.length>80||game.length>60||description.length>400){fs.unlinkSync(req.file.path);return res.status(400).json({error:"Проверьте поля публикации"})}
  const info=db.prepare("INSERT INTO posts(user_id,title,game,description,image,status) VALUES(?,?,?,?,?,'pending')").run(req.session.userId,title,game,description,"/uploads/"+req.file.filename);
  res.json({ok:true,id:info.lastInsertRowid});
 });
});
app.post("/api/posts/:id/like",requireAuth,(req,res)=>{
 const id=Number(req.params.id);
 if(!db.prepare("SELECT 1 FROM posts WHERE id=?").get(id))return res.status(404).json({error:"Публикация не найдена"});
 const old=db.prepare("SELECT 1 FROM likes WHERE user_id=? AND post_id=?").get(req.session.userId,id);
 if(old)db.prepare("DELETE FROM likes WHERE user_id=? AND post_id=?").run(req.session.userId,id);
 else db.prepare("INSERT OR IGNORE INTO likes(user_id,post_id) VALUES(?,?)").run(req.session.userId,id);
 res.json({liked:!old,likes:db.prepare("SELECT count(*) n FROM likes WHERE post_id=?").get(id).n});
});
app.get("/api/posts/:id/comments",(req,res)=>{
 res.json({comments:db.prepare("SELECT c.id,c.body,c.created_at,u.username,u.id user_id FROM comments c JOIN users u ON u.id=c.user_id WHERE c.post_id=? ORDER BY c.id DESC").all(Number(req.params.id))});
});
app.post("/api/posts/:id/comments",requireAuth,(req,res)=>{
 const body=String(req.body.body||"").trim(), id=Number(req.params.id);
 if(!body||body.length>500)return res.status(400).json({error:"Комментарий должен быть от 1 до 500 символов"});
 if(!db.prepare("SELECT 1 FROM posts WHERE id=?").get(id))return res.status(404).json({error:"Публикация не найдена"});
 db.prepare("INSERT INTO comments(user_id,post_id,body) VALUES(?,?,?)").run(req.session.userId,id,body);res.json({ok:true});
});
app.delete("/api/posts/:id",requireAuth,(req,res)=>{
 const p=db.prepare("SELECT * FROM posts WHERE id=?").get(Number(req.params.id));
 if(!p)return res.status(404).json({error:"Публикация не найдена"});
 const u=currentUser(req), isAdmin=publicUser(u).admin;
 if(p.user_id!==u.id&&!isAdmin)return res.status(403).json({error:"Можно удалять только свои публикации"});
 deletePost(p.id);res.json({ok:true});
});
app.post("/api/posts/:id/report",requireAuth,(req,res)=>{
 const id=Number(req.params.id), reason=String(req.body.reason||"Нарушение правил").trim().slice(0,200);
 if(!db.prepare("SELECT 1 FROM posts WHERE id=?").get(id))return res.status(404).json({error:"Публикация не найдена"});
 if(db.prepare("SELECT user_id FROM posts WHERE id=?").get(id).user_id===req.session.userId)return res.status(400).json({error:"Нельзя пожаловаться на собственную публикацию"});
 try {db.prepare("INSERT INTO reports(post_id,reporter_id,reason) VALUES(?,?,?)").run(id,req.session.userId,reason);res.json({ok:true})}
 catch(e){res.status(409).json({error:"Ты уже отправлял жалобу на эту публикацию"})}
});
app.get("/api/admin/reports",requireAdmin,(req,res)=>{
 const rows=db.prepare(`SELECT r.id report_id,r.reason,r.created_at report_date,p.id,p.title,p.game,p.description,p.image,p.user_id,u.username
 FROM reports r JOIN posts p ON p.id=r.post_id JOIN users u ON u.id=p.user_id
 WHERE r.status='open' ORDER BY r.created_at ASC`).all();
 res.json({reports:rows});
});
app.post("/api/admin/reports/:id/resolve",requireAdmin,(req,res)=>{
 db.prepare("UPDATE reports SET status='resolved' WHERE id=?").run(Number(req.params.id));res.json({ok:true});
});
app.delete("/api/admin/posts/:id",requireAdmin,(req,res)=>{
 if(!deletePost(Number(req.params.id)))return res.status(404).json({error:"Публикация не найдена"});
 res.json({ok:true});
});
app.get("/api/users/:username",(req,res)=>{
 const u=db.prepare("SELECT id,username,bio,created_at FROM users WHERE username=?").get(req.params.username);
 if(!u)return res.status(404).json({error:"Пользователь не найден"});
 const viewer=currentUser(req), own=!!viewer&&viewer.id===u.id, admin=!!viewer&&publicUser(viewer).admin;
 const posts=db.prepare("SELECT p.*,u.username FROM posts p JOIN users u ON u.id=p.user_id WHERE p.user_id=? AND (p.status='approved' OR ? OR ?) ORDER BY p.id DESC").all(u.id,own?1:0,admin?1:0);
 res.json({user:publicUser(u),posts:posts.map(p=>postShape(p,viewer?.id))});
});
app.patch("/api/me",requireAuth,(req,res)=>{
 const bio=String(req.body.bio||"").trim().slice(0,180);
 db.prepare("UPDATE users SET bio=? WHERE id=?").run(bio,req.session.userId);res.json({user:publicUser(currentUser(req))});
});
app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
app.listen(PORT,()=>console.log(`GameRails работает: http://localhost:${PORT}`));
