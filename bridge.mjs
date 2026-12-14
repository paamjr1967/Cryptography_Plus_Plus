// Run a single prepared laboratory message. No secrets supplied on the command line.
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import { readFileSync } from 'node:fs';
const [dir, name, cls, op] = process.argv.slice(2);
const [message,key,iv] = JSON.parse(readFileSync(0,'utf8')).map(x=>Uint8Array.from(Buffer.from(x,'hex')));
const group = name==='enigma'?'mechanical': ['a5','rabbit'].includes(name)?'stream-ciphers':'block-ciphers';
const module = await import(pathToFileURL(resolve(dir,'transforms',group,name+'.js')));
const transform = new module[cls + (group==='block-ciphers'?op:'')+'Transform']();
const result = name==='enigma'? Buffer.from(transform.transform(Buffer.from(message).toString('ascii'))) :
  Buffer.from(transform.transform(message,key,iv));
process.stdout.write(result.toString('hex'));
