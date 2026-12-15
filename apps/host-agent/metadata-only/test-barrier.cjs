'use strict';
// Test-only guard for unexpected dependency expansion. No Agent imports.
// This regression check is not an OS security boundary.
const Module=require('node:module');
const path=require('node:path');
const load=Module._load;
const allowed=new Set(['node:fs','node:os','node:path','node:crypto','node:buffer']);
Module._load=function(request,parent,isMain){
  if(!allowed.has(request)) {
    const target=Module._resolveFilename(request,parent);
    if(!path.isAbsolute(target)||path.dirname(target)!==__dirname ||
        !/^(?:test|dry-run|adapter|fixtures|collector|projection|config|model)\.cjs$/.test(path.basename(target))) {
      throw new Error('UNEXPECTED_DEPENDENCY');
    }
  }
  return load.call(this,request,parent,isMain);
};
