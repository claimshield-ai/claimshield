import assert from 'node:assert/strict';
import {test} from 'node:test';
import {splitX12Segments,formatX12ForEditor,locateFinding} from './x12FindingMap.js';
const original='ISA*some~GS*one~ST*837*1~CLM*PROFCLM001*100~LX*1~SV1*HC:99213*100*UN*1~SE*6*1~';
test('formatter preserves exact X12 values and offsets',()=>{
  const pretty=formatX12ForEditor(original);
  assert.equal(pretty.replaceAll('\n',''),original);
  const segments=splitX12Segments(pretty);
  assert.equal(segments[3].tag,'CLM');
  assert.equal(pretty.slice(segments[5].start,segments[5].end).trim(),'SV1*HC:99213*100*UN*1~');
});
test('exact zero-based segment index wins with repeated tags',()=>{
  const s=splitX12Segments('CLM*A*10~LX*1~SV1*HC:1*10~LX*2~SV1*HC:2*20~');
  assert.equal(locateFinding({segmentIndex:4,ruleId:'CMS837P.SV1'},s).text,'SV1*HC:2*20~');
  assert.equal(locateFinding({segmentIndex:0},s).tag,'CLM');
});
test('claim and line fallback when exact position absent',()=>{
  const s=splitX12Segments('CLM*A*10~LX*1~SV1*HC:1*10~LX*2~SV1*HC:2*20~CLM*B*10~LX*1~SV1*HC:3*10~');
  assert.equal(locateFinding({ruleId:'LINE.CHARGE',claimIndex:1,lineIndex:2},s).text,'SV1*HC:2*20~');
  assert.equal(locateFinding({ruleId:'CLINICAL.DUPLICATE',claimIndex:2},s).text,'CLM*B*10~');
});
test('unlocatable findings do not highlight unrelated lines',()=>{
  const s=splitX12Segments('CLM*A*10~LX*1~');
  assert.equal(locateFinding({ruleId:'UNKNOWN',message:'Nothing specific'},s),null);
  assert.equal(locateFinding({segmentIndex:99,ruleId:'CLM',claimIndex:1},s),null);
});
test('duplicate findings point at the interchange and the duplicated claim',()=>{
  const s=splitX12Segments(original+'CLM*PROFCLM002*100~LX*1~');
  assert.equal(locateFinding({ruleId:'X12.DUPLICATE.INTERCHANGE',message:'Interchange already received: ISA13 000000001'},s).tag,'ISA');
  assert.equal(locateFinding({ruleId:'CLAIM.DUPLICATE.EXACT',claimIndex:2},s).text,'CLM*PROFCLM002*100~');
});
