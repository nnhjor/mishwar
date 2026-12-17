// Transparent encryption for a public repo (git clean/smudge filter, no install needed).
// Deterministic AES-256-CTR, IV = HMAC(key, plaintext) so unchanged files stay unchanged in git.
//   node tools/crypt.mjs clean|smudge   (git filter, stdin→stdout)
//   node tools/crypt.mjs decrypt-tree   (CI: decrypt every encrypted file in place)
//   node tools/crypt.mjs decrypt-file <in> <out>
// Key: env MISHWAR_KEY (base64, 32 bytes) or file .git/mishwar.key
import {createCipheriv,createDecipheriv,createHmac} from 'node:crypto';
import {readFileSync,writeFileSync,readdirSync,statSync} from 'node:fs';
import {join} from 'node:path';
const MAGIC=Buffer.from('MSHWR1\0');
const key=Buffer.from((process.env.MISHWAR_KEY||readFileSync('.git/mishwar.key','utf8')).trim(),'base64');
if(key.length!==32)throw Error('bad key');
const enc=b=>{if(b.subarray(0,MAGIC.length).equals(MAGIC))return b;const iv=createHmac('sha256',key).update(b).digest().subarray(0,16);const c=createCipheriv('aes-256-ctr',key,iv);return Buffer.concat([MAGIC,iv,c.update(b),c.final()]);};
const dec=b=>{if(!b.subarray(0,MAGIC.length).equals(MAGIC))return b;const iv=b.subarray(MAGIC.length,MAGIC.length+16);const d=createDecipheriv('aes-256-ctr',key,iv);return Buffer.concat([d.update(b.subarray(MAGIC.length+16)),d.final()]);};
const [cmd,a,b]=process.argv.slice(2);
if(cmd==='clean')process.stdout.write(enc(readFileSync(0)));
else if(cmd==='smudge')process.stdout.write(dec(readFileSync(0)));
else if(cmd==='decrypt-file')writeFileSync(b,dec(readFileSync(a)));
else if(cmd==='encrypt-file')writeFileSync(b,enc(readFileSync(a)));
else if(cmd==='decrypt-tree'){const walk=d=>{for(const f of readdirSync(d)){if(f==='.git'||f==='node_modules')continue;const p=join(d,f);if(statSync(p).isDirectory())walk(p);else{const x=readFileSync(p);if(x.subarray(0,MAGIC.length).equals(MAGIC))writeFileSync(p,dec(x));}}};walk('.');}
else throw Error('usage');
