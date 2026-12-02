(function(){function r(e,n,t){function o(i,f){if(!n[i]){if(!e[i]){var c="function"==typeof require&&require;
if(!f&&c)return c(i,!0);throw new Error("Cannot find module '"+i+"'")}var p=n[i]={exports:{}};
e[i][0].call(p.exports,function(r){var n=e[i][1][r];return o(n||r)},p,p.exports,r,e,n,t)}return n[i].exports}
for(var u=0;u<t.length;u++)o(t[u]);return o}return r})()({1:[function(require,module,exports){
var purify=require("./vendor/purify.min.js");
module.exports.showBanner=function(){document.getElementById("banner").innerHTML=purify.sanitize(location.hash.slice(1))};
},{"./vendor/purify.min.js":2}]},{},[1]);
