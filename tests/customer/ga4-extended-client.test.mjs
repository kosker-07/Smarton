import test from 'node:test';import assert from 'node:assert/strict';
import {projectGA4Report} from '../../web/customer/api.mjs';
const now=Math.floor(Date.now()/1000),row={group:'all',sessions:25,engagedSessions:23,activeUsers:21,keyEventsMicros:4125000};
const r={schemaVersion:1,report:'overview',current:[row],previous:[row],quality:'observed_not_final',asOf:now,currentStart:'2026-12-15',currentEnd:'2026-12-21',previousStart:'2026-12-08',previousEnd:'2026-12-14',receiptSha:'a'.repeat(64)};
test('exact overview and distinct periods',()=>assert.deepEqual(projectGA4Report('overview',r,now),r));
test('denials malformed periods, stale, extra fields, small positive and raw labels',()=>{for(const x of [{...r,currentStart:'2026-12-14'},{...r,asOf:now-172801},{...r,raw:'private'},{...r,current:[{...row,sessions:3,engagedSessions:2}]},{...r,current:[{...row,group:'user@example.com'}]}])assert.equal(projectGA4Report('overview',x,now),null);});
test('real zero only explicit',()=>{const z={...row,sessions:0,engagedSessions:0,activeUsers:0,keyEventsMicros:0};assert.equal(projectGA4Report('overview',{...r,current:[z]},now).current[0].sessions,0);assert.equal(projectGA4Report('overview',{...r,current:[]},now),null);});
