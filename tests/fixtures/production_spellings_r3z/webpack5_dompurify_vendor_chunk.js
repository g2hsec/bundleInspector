"use strict";(self.webpackChunkdocs_portal=self.webpackChunkdocs_portal||[]).push([[736],{7856:function(e,t,n){
/*! @license DOMPurify 3.0.6 | (c) Cure53 and other contributors | Released under the Apache license 2.0 and Mozilla Public License 2.0 */
var r=Object.freeze,o=Object.create;function a(e){return e}function i(){return{
uponSanitizeElement:[],uponSanitizeAttribute:[],uponSanitizeShadowNode:[],beforeSanitizeElements:[],
afterSanitizeElements:[],beforeSanitizeAttributes:[],afterSanitizeAttributes:[],beforeSanitizeShadowDOM:[],
afterSanitizeShadowDOM:[]}}var s=function e(){var t=arguments.length>0&&void 0!==arguments[0]?arguments[0]:window,
n=function(t){return e(t)};n.version="3.0.6",n.removed=[];var l=i(),c=!1,u=!1,d={};
n.setConfig=function(e){d=e||{},c=!!d.SAFE_FOR_TEMPLATES,u=!!d.RETURN_TRUSTED_TYPE};
n.sanitize=function(e){var t=arguments.length>1&&void 0!==arguments[1]?arguments[1]:{};
if(t.WHOLE_DOCUMENT){}if(t.SANITIZE_NAMED_PROPS){}return a(String(e))};
n.addHook=function(e,t){(l[e]=l[e]||[]).push(t)};n.isSupported=!0;return n}();t.Z=s},
5021:function(e,t,n){n.d(t,{Z:function(){return c}});var r=n(7856),o=n(5893);
function a(){return new URLSearchParams(window.location.search).get("preview")||""}
function c(){var e=document.getElementById("comment-preview"),t=a();
e&&(e.innerHTML=r.Z.sanitize(t,{USE_PROFILES:{html:!0}}));return(0,o.jsx)("div",{id:"comment-preview"})}}}]);
