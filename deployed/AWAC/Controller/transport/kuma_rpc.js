'use strict';
const fs = require('fs');
const {io} = require('/app/node_modules/socket.io-client');
let stage='input';
const fail=(code)=>{throw Error(code)};
(async () => {
 const input = JSON.parse(fs.readFileSync(0,'utf8'));
 const allowed = ['getMaintenance','getMonitorMaintenance','getMaintenanceStatusPage','pauseMaintenance','resumeMaintenance'];
 if (!allowed.includes(input.event) || !Number.isSafeInteger(input.id) || input.id <= 0 || !(typeof input.token === 'string' || (typeof input.username === 'string' && typeof input.password === 'string'))) fail('invalid_input');
 stage='connect';
 const socket = io('http://127.0.0.1:4301',{reconnection:false,timeout:4000,autoConnect:false});
 try {
  await new Promise((resolve,reject)=>{socket.once('connect',resolve);socket.once('connect_error',()=>reject(Error('connection_failed')));socket.connect();});
  const rpc = (name,...args) => new Promise((resolve,reject)=>socket.timeout(5000).emit(name,...args,(err,result)=>{
   if(err) return reject(Error('timeout'));
   if(result?.tokenRequired===true) return reject(Error('2fa_required'));
   if(!result || typeof result!=='object') return reject(Error('invalid_ack'));
   if(result.ok!==true) return reject(Error('denied'));
   resolve(result);
  }));
  stage='login';
  if (typeof input.username === 'string') await rpc('login',{username:input.username,password:input.password});
  else await rpc('loginByToken',input.token);
  stage=input.event;
  const result = await rpc(input.event,input.id);
  process.stdout.write(JSON.stringify(result));
 } finally {socket.disconnect();}
})().catch(e=>{const safe=['invalid_input','connection_failed','timeout','2fa_required','invalid_ack','denied'];process.stderr.write('AWAC_RPC:'+stage+':'+(safe.includes(e.message)?e.message:'internal_error'));process.exitCode=1;});
