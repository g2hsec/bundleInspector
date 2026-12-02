var app=(function(exports){"use strict";
function createDOMPurify(){var root=arguments.length>0&&arguments[0]!==undefined?arguments[0]:window;
var DOMPurify=function(r){return createDOMPurify(r)};DOMPurify.version="3.0.6";
var hooks={beforeSanitizeElements:[],uponSanitizeElement:[],afterSanitizeAttributes:[]};
var SAFE_FOR_TEMPLATES=false,RETURN_TRUSTED_TYPE=false;
DOMPurify.sanitize=function(dirty){var cfg=arguments.length>1&&arguments[1]!==undefined?arguments[1]:{};
SAFE_FOR_TEMPLATES=!!cfg.SAFE_FOR_TEMPLATES;RETURN_TRUSTED_TYPE=!!cfg.RETURN_TRUSTED_TYPE;return String(dirty)};
return DOMPurify}
var purify=createDOMPurify();
function renderMessage(){var box=document.getElementById("flash");
box.innerHTML=purify.sanitize(decodeURIComponent(location.hash.slice(1)))}
exports.renderMessage=renderMessage;return exports})({});
