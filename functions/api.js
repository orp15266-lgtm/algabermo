const { getStore } = require('@netlify/blobs');
const crypto = require('crypto');

const ADMIN_USERNAME = 'ادمن';
const ADMIN_PASSWORD = '735425512';
const SECRET = process.env.ALJABER_SECRET || 'CHANGE-ME-ALJABER-SECRET-2026';
function getDataStore() {
  // Create the store inside the Function runtime. Netlify automatically
  // supplies the site context to Blobs when this Function runs on Netlify.
  return getStore('aljaber-data');
}

async function read(key, fallback) {
  const store = getDataStore();
  const value = await store.get(key, { type: 'json', consistency: 'strong' });
  return value == null ? fallback : value;
}
async function write(key, value) {
  const store = getDataStore();
  await store.setJSON(key, value);
}

function sign(payload) { return crypto.createHmac('sha256', SECRET).update(payload).digest('hex'); }
function makeToken(user) {
  const payload = Buffer.from(JSON.stringify({ id:user.id||'admin', username:user.username, role:user.role, name:user.name, branch:user.branch||'', exp:Date.now()+7*24*60*60*1000 })).toString('base64url');
  return `${payload}.${sign(payload)}`;
}
function verifyToken(token) {
  if (!token) return null;
  const [payload, signature] = String(token).split('.');
  if (!payload || !signature || signature.length !== 64) return null;
  const expected = sign(payload);
  if (!crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected))) return null;
  try { const data=JSON.parse(Buffer.from(payload,'base64url').toString('utf8')); return data.exp>Date.now()?data:null; } catch (_) { return null; }
}
function auth(event) {
  const h=event.headers||{}; const header=h.authorization||h.Authorization||'';
  return verifyToken(header.replace(/^Bearer\s+/i,''));
}
function response(statusCode, body) { return { statusCode, headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'}, body:JSON.stringify(body) }; }
function ok(body){return response(200,body);} function bad(message,statusCode=400){return response(statusCode,{message});}
function requireUser(event){return auth(event);} function requireAdmin(event){const u=auth(event);return u&&u.role==='admin'?u:null;}

function hashPassword(password) {
  const salt=crypto.randomBytes(16).toString('hex');
  const hash=crypto.pbkdf2Sync(password,salt,120000,32,'sha256').toString('hex');
  return `${salt}:${hash}`;
}
function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt,hash]=stored.split(':');
  const candidate=crypto.pbkdf2Sync(password,salt,120000,32,'sha256').toString('hex');
  return hash.length===candidate.length && crypto.timingSafeEqual(Buffer.from(hash),Buffer.from(candidate));
}

async function addLog(user, action, details) {
  const logs=await read('logs',[]);
  logs.unshift({id:Date.now()+Math.random(),timestamp:new Date().toLocaleString('ar-EG'),user:user.name,action,details});
  await write('logs',logs.slice(0,5000));
}

exports.handler = async (event) => {
  try {
    const qs=event.queryStringParameters||{}; const action=qs.action||''; const method=event.httpMethod||'GET';
    let body={}; try{body=event.body?JSON.parse(event.body):{};}catch(_){return bad('بيانات الطلب غير صحيحة.');}

    if(action==='health'&&method==='GET'){
      // This endpoint verifies the Function itself without touching stored data.
      return ok({success:true,service:'aljaber-api'});
    }

    if(action==='login'&&method==='POST'){
      const username=String(body.username||'').trim(); const password=String(body.password||'');
      if(username===ADMIN_USERNAME&&password===ADMIN_PASSWORD){
        const user={id:'admin',name:'ادمن',username:ADMIN_USERNAME,role:'admin',branch:'المكتب الرئيسي'};
        return ok({user,token:makeToken(user)});
      }
      const users=await read('users',[]); const user=users.find(u=>u.username===username);
      if(!user) return bad('اسم المستخدم أو كلمة المرور غير صحيحة.',401);
      const valid=user.passwordHash?verifyPassword(password,user.passwordHash):(user.password===password);
      if(!valid)return bad('اسم المستخدم أو كلمة المرور غير صحيحة.',401);
      if(!user.passwordHash){user.passwordHash=hashPassword(password);delete user.password;await write('users',users);}
      const safe={id:user.id,name:user.name,username:user.username,role:'user',branch:user.branch||''};
      return ok({user:safe,token:makeToken(safe)});
    }

    if(action==='me'&&method==='GET'){const u=requireUser(event);return u?ok({user:u}):bad('انتهت جلسة الدخول.',401);}
    const user=requireUser(event); if(!user)return bad('يجب تسجيل الدخول أولاً.',401);

    if(action==='bootstrap'&&method==='GET'){
      const allTickets=await read('tickets',[]); const settings=await read('settings',{reportResetAt:null});
      const tickets=user.role==='admin'?allTickets:allTickets.filter(t=>t.ownerUsername===user.username);
      const result={tickets,settings};
      if(user.role==='admin'){
        result.users=(await read('users',[])).map(u=>({id:u.id,name:u.name,username:u.username,branch:u.branch,role:u.role,passwordMasked:'••••••'}));
        result.logs=await read('logs',[]);
      }
      return ok(result);
    }

    if(action==='ticket'&&method==='POST'){
      const tickets=await read('tickets',[]); const t=body.ticket||{}; const now=new Date().toISOString();
      const ticket={id:Date.now()+Math.floor(Math.random()*1000),...t,ownerUsername:user.username,createdBy:user.name,createdAt:now,printDate:new Date().toLocaleString('ar-EG'),lastModifiedBy:user.name,lastModified:now};
      tickets.unshift(ticket); await write('tickets',tickets); await addLog(user,'إصدار تذكرة جديدة',`تم قطع تذكرة باسم: ${ticket.name} بسعر: ${ticket.price} عبر فرع/مكتب: ${ticket.agent}`); return ok({ticket});
    }

    if(action==='ticket'&&method==='PUT'){
      const tickets=await read('tickets',[]); const id=Number(body.id); const index=tickets.findIndex(t=>Number(t.id)===id); if(index<0)return bad('التذكرة غير موجودة.',404);
      const old=tickets[index]; if(user.role!=='admin'&&old.ownerUsername!==user.username)return bad('لا يمكنك تعديل هذه التذكرة.',403);
      const now=new Date().toISOString(); tickets[index]={...old,...(body.ticket||{}),id:old.id,ownerUsername:old.ownerUsername,createdBy:old.createdBy,createdAt:old.createdAt,lastModifiedBy:user.name,lastModified:now};
      await write('tickets',tickets); await addLog(user,'تعديل تذكرة',`تم تعديل تذكرة المسافر: ${tickets[index].name}`); return ok({ticket:tickets[index]});
    }

    if(action==='ticket'&&method==='DELETE'){
      const tickets=await read('tickets',[]); const id=Number(qs.id); const ticket=tickets.find(t=>Number(t.id)===id); if(!ticket)return bad('التذكرة غير موجودة.',404);
      if(user.role!=='admin'&&ticket.ownerUsername!==user.username)return bad('لا يمكنك حذف هذه التذكرة.',403);
      await write('tickets',tickets.filter(t=>Number(t.id)!==id)); await addLog(user,'حذف تذكرة',`تم حذف تذكرة المسافر: ${ticket.name}`); return ok({success:true});
    }

    if(action==='tickets_all'&&method==='DELETE'){
      const admin=requireAdmin(event);if(!admin)return bad('هذه العملية للأدمن فقط.',403);await write('tickets',[]);await addLog(admin,'حذف جميع التذاكر','تم حذف جميع التذاكر من الأرشيف بعد انتهاء الرحلة.');return ok({success:true});
    }

    if(action==='reset_reports'&&method==='POST'){
      const admin=requireAdmin(event);if(!admin)return bad('هذه العملية للأدمن فقط.',403);const settings={reportResetAt:new Date().toISOString()};await write('settings',settings);await addLog(admin,'تصفير التقارير','تم تصفير عدادات وتقارير المبيعات مع الاحتفاظ بأرشيف التذاكر.');return ok({settings});
    }

    if(action==='user'&&method==='POST'){
      const admin=requireAdmin(event);if(!admin)return bad('هذه العملية للأدمن فقط.',403);
      const name=String(body.name||'').trim(),username=String(body.username||'').trim(),password=String(body.password||''),branch=String(body.branch||'فرع جديد').trim();
      if(!name||!username||!password)return bad('يرجى ملء بيانات الموظف كاملة.');if(username===ADMIN_USERNAME)return bad('اسم المستخدم محجوز للأدمن.');
      const users=await read('users',[]);if(users.some(u=>u.username===username))return bad('اسم المستخدم هذا موجود مسبقاً.');
      users.push({id:Date.now(),name,username,passwordHash:hashPassword(password),branch,role:'user'});await write('users',users);await addLog(admin,'إضافة موظف جديد',`تم إضافة حساب: ${name} لمكتب: ${branch}`);return ok({success:true});
    }

    if(action==='user'&&method==='DELETE'){
      const admin=requireAdmin(event);if(!admin)return bad('هذه العملية للأدمن فقط.',403);const id=Number(qs.id);const users=await read('users',[]);const target=users.find(u=>Number(u.id)===id);if(!target)return bad('المستخدم غير موجود.',404);if(target.role==='admin')return bad('لا يمكن حذف حساب الأدمن.',403);await write('users',users.filter(u=>Number(u.id)!==id));await addLog(admin,'حذف موظف',`تم حذف حساب الموظف: ${target.name}`);return ok({success:true});
    }

    return bad('الطلب غير معروف.',404);
  } catch(error) {
    console.error('ALJABER API ERROR',error);
    return bad('حدث خطأ داخلي في الخادم.',500);
  }
};
