"""Machine-authorized graph-overflow contracts for endpoint Array reconvergence."""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import pytest

from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as endpoints_module
from bundleInspector.rules.detectors.endpoints import EndpointDetector

# zlib-ng (``zlib.ZLIBNG_VERSION``, linked by CPython 3.14's Windows builds) encodes DEFLATE
# differently from stock zlib. Kept local rather than imported from ``tests.fixtures``: worker
# processes execute this file by path, where the ``tests`` package may not be importable.
_ZLIB_NG = hasattr(zlib, "ZLIBNG_VERSION")

_AUTHORITY_B85 = (
    "c-rk;>vQ8ca{pIQtbFj?NVY`1<?;vFmU5fhWRu;wq$;+H1(A@&F-0l_Wm`Av|2^FefN#l?J(tYv%@<q5qtR$||Im%s7mLR+-"
    "#QEbIoZU*8h^1wAXXwwq&2ppP%xSB#CIK;#C~{x^2mdY_+T}xF!D;JZ|)javRy-}H9?xw=XETk^rO&vX;`s;zf2q+1d$8$qR"
    "@#q0TzwLI^eEg3n;r}RElM#SQ0&mkUjaylC5~+E`bLYh()3@knkMJJ_yf==2FCuREzj}UJEx79`JPo%*HDoSa*$Z69kPU-iX"
    "G62h#k_Qmudb;%!5|^4%BcV-P)AjT`H)zy8c(vEqIxJf^c5UnC-CGTOwhXhyLoV#o}{v+wc%O3NtN5G!{?7(}!1Mc|>BEE&Z"
    "KGQ3ILXeA^xq-9LPwRD%9MZgm$qvZI~K~j+KiG?5fi3qk1vhK@eDKQGObf}Yn*kB|KWvNJuY<wElCJxkJ$Bn{;?}^YAG|CAv"
    "2qWUGd9ri@!5@Wmw9qZ=R}{~E4=OlZ!U!O%)Jt82^hYr9%-w`Nh%Hh>O3h7(;|uf_%#Ai-g6VPOZCo1nr3ls_Ul3-Xv+pQ>E"
    "*wAf#IrSSneUZY%|(o34&q#IXw21MM)S|01DFG2hRWtR_lcuwIaaEzKLPWJ591S~K1FL}0JLSSlmlA<R+25!iTM*$Xk~SO28"
    "qWUWv2#j+<Hm#{*@TZn*rpx97YF~#Q&StRqL;xX3Zh{m*0N*w{!McM&YTqS*_&>s)>UVyZD5?kz&nbo<y;{IDw9?c*Bi?DE!"
    "b6p#;kX>ASwKilY5IIUx@(X4nNZR~O72I+(ZfIS3NW2^i4or^S`ow(hwviq`!Ll`ERJ5fY4!Rsx5Ng7lp)1P&km*E&A7&L~x"
    ">zNo83Of)Qk6*$^U+Jt6YX_7~MxI@W;;w7A*2vs3W#50Zk!ViSA<X{YA>pp2}2{b9Cp>k3C^O>ig$tuaX9U=t^IJW-%*Ps4#"
    "@@e|}&-Uzz|2A6w_dmDSbH5#kKVLq&;eTBGe#Y1S8TVFx*aYi>@%ufaiBj@}3%&BN`{j~o!3tU+w}3)min`LSb`h%ll@Ba-T"
    "cf@bbSh$$%qEVZ2VlV<V*`+&J%L8Zb{FKpeUL%BrG7ameaBaL1rU%p_c32Do#;`-3sf!%cnC)0${Xn691PUs@wN%g5AM)7Ua"
    "JB4BbqexGzmzXE?*y15pWDxZpMPUOFj=Yk%OwbaU^9^x}Zf(Fh4F2s^$4I@k2LhW|Puk6=5n!nxySVw5GTNqgPYPVIl#vB1y"
    "ViH+ZEnm~92kDv%%nGeQqc4=~g5SF26J=YHS=(AC!k;yiSoqWA%D1STUIb+AiMzyN|Gqo7<OxsH99h{@*HFe!jqsvoavl}|_"
    "vCXO~2a{{BIw6A}V#P~ektP_}lK!?J6;q9sfQUa@iu1dg|KqLT9rqhLPz938yM5s9k+$O>c5qj&$2NEbE7ofXrsAP~lz*&A1"
    "AaJR9YYo_h2E0s?HNqay=4w6$y_Ym+WU0=4<J}9K&X;_H#(~Aaw*q12SZJm!7-pSxCUQP2nqO`+?r*K}ZI%C9t8uG(aI3p;T"
    "kgZH?!>L?1<@(>gQ%#UQ1+g_sG_Pj1(uo_ON5c79?2!QdwuAWZBIs{_NZsKX2W*7HEVURucz(S_29ZSoDHr!-3jD%J6*eN_e"
    "Z_%pmW)~>~#jyX@6pm?A9oyy%Gt}`;|&LP?NuhF)#ROax+)nJlWx%Nu_R*GIJpOEYFwK$+c{q)ue$+s+$i~PCekOyb7YL<T}"
    "V!Ib}>%sU^_W?be{G$|<7<!kiyIrY(U?LDo+^#!<<BY0SmaEB>6*)lIS(I`b_$+G9{!uul!fIGza3<j~02J)48v0`XHQ*EFn"
    "WIOOuojIum4120e4;H_GtS-aJ`noh4TuRzD!!`ZMi>-GEHVax7J?CDi&GVNUTdUks<9JH=x{ob_OnT@8??%=XLoL*jQRFr3g"
    "jjA#Fnd-QT9SN+Xz#+`!5N$*;V7TI8GHdnhncW}sJHt_LFtz*LNpEm{J-D1sC;h9@Xx8lxT9=SI9Zvew_Uvjh8FjA)y<zWqc"
    "y(<b%0mpERR{vU$G`=??zL~KMKQeUU3F)(&Zyh5FFW1dv}X@Gqh6<fc{Q5acBkDR4SJJq{}KxJ2b1aLpa+r|PJoG7*S1@Tnx"
    "A1FAdgUc!-2TxF175h1(>YxSNvWOAj~&@KyIvMbe&vqsSUKoEHGZf;A-KhXlL9e!&f>_^QKI_J5U-Pn{sxm3o3JLlY_b@?fN"
    "DMuQ!S2>v(>w!iPeuJ1ko}?zv`aTL%R$wxr-73snkj?Zk?=wnhNs5I&UKs>7axn`sxDF@WV10jtp74p4h*lZb>W7IO^uh30C"
    "I@~uLA0<TWVu+mBuc`NjWcB@lXKxn#)X;3-U$&#9A^mYinD|%9o?Z<UcO#{vY1f$BIUB<Xv1QlQg#3hwERDBpnn}j-sAnAu2"
    "p%VZ<GHzG?Gw3vW5#VIj4Sr?HY3L;_r<T3iuDnzrD|M14qt@Wkz8cN!>(2E0x;tqNu4dOmgvBmQ8iVO*HnUq(m?CWZ>hikV>"
    "GeC8P!N2k>+Y;Q(Mtx}8B)O}hRc)Re$!d1Cx^NGDBL57?28AA<YtqfettW-!TZV8N51c+x+^SxFWs7$`Mo6T1M2rutw!7LrC"
    "15Y-#tdPar%3;y&B8Df#QLI?i(a<*n-0w2p_*1@p6~pVtyGkh2c1gl8Y}d=S(rp!e*N#{z}L(bC*zv@-&+_p?FU2E+{=sRG%"
    "8`al0UP^pdIPD{loyUaI*?uuTXbk|{K1l5Zu8lBI~Be2G(*-c+C^V4ShRv{{I2k=Q*Rs3rAa%M>f;EX}yN(<`#Lwn@Q*o~vl"
    "mPXQNYLo_m<-87@hGb|55#p4+n7V{+o_ViLdjUrQi7z0w!4eYXHej;@d(spJxHE;_db988O&LKd$qcFBUwTRxQHk*Sun9ev?"
    "J3dnH#4tn3%65Ph(ZW6u2Ji8fdBO$vL3o-a+<#yYqOzL3qtkTbsG%xrzt%}z3cdWS!W~+^mX7$J4el5y>8T1hRtkn0O!+7*T"
    "@mGob(^Yglj=h6NODT7PoPJF%>|a`%nd+Wke!mxhA{{7O;Us5{!Dz+sGX)GmP-#Gb^lSkW(0f`gWd_iIJRP&W0i<|H;h!W!K"
    "jvy4W{(DQQ5GQ)PzwKPdqnUN)OWEOYur?q-i$QW|VgFpTOeRU_+>=w0Ds2ug=8nC9s>q4#qjd(igP+ea;lIGd(C~6CoQ6Z4N"
    "9Wj?kka5ui&i-l%0D7J%AimUl;G^R6Z_TOA$6*qQpLr7rnOsIm17H)o_0=W5UFlnCM&>QoJ0BwOs8;v@3~iI$`HiIn=QoXn7"
    "w8-Avj7fiEKwF{#b8;%;FzC|OK=gd^gmBv!wN1|=bMe-y>$cmaMGyYOZr4tx%h#P#Fr5J`(AIa%Aij#`d3@OtpATxnv8&*co"
    "N+MD*129aeOd~)^YLD?;tE}11MdT&oE{{EgR-Z^O;%KE&8+eHr3=1k4w7rJ^vB*_do0^~XiXqys-ruq`CS*>(YBkj@+U*u*c"
    "EH`JbZRb6+dEW~(r6-36qIwG4<7Mb**oGP#W1+Dekxn1CT=c#r-34E(&vj66LdM4ZB-w&pqqpYpvB<xq9ly!Yh}vex!T&tiG"
    "b$pdCWr;1x{qhkjD9RBe7<YQXe)bmNUCywJRmN)@2MlkhCz?Grh?$^C;=vp{w%>ode~Yqof4g%oA)HIp-<oXueJ@b<}Bun%c"
    "aZ#;EJNeM*HZJnQ5;98UuSv@gF=2Mb^dAh=4Gq`vqs7aG(t@dWp<^&&u4TqhLD;+FeK>jQZ}fP*V^2T64nfB>6-L$%IF`%n1"
    "=g^%Txu-BI3Qul7}nq1BUyV>KT)MC><%-oIlwexq~Y<8ztPjtkdqT7~uAC-MiC==*&4r6s*h&=XEn${%DiE(N-Lgz_gsMMZ6"
    "m?@s%kV&)#Ty%qt^dE(mTs?(?ZtNw}et7{!qcxfzaCbP|4SvAg54fw_3Mj$d;2Vd#osQC8)a$jrbJVkcpk6KN75AoI*_Jv6|"
    "MsEFojH7{4x_2VclguL{0b-T^wBqc*ez$EV7w;6!F4AFX6(b5R2GmhqBrpZt|8@?ki=?D%W~PdJ}7+DiM~SlBhT{f0W%0<+a"
    "Jk_+aC+dG3}4$h+`#z7;1k^+g$NA&_LGHqV#3TDLzn;uWt$!L{B?I-!%?)-VK6Tj?wxfVJS6Llc2-=Qx)~+kti*irj*L=f~V"
    "q|5UpR7R$>srnD!_B&!DQjx&7+C_K|Rv$}1-+wbZo7GE-TWKur_a2WqN28I#trjnd**j_>abCR2_5Ch^iNuT~O%;AIgn4_T1"
    "j=UeW@RIS@Z=rp!<By`fz0;lNLwNL#p+?`tX_KGBQa+yXsd9N#o3%toP7Q$>BXuQQ8u)5Xn{}<#f9`xCF#^*@LEy}YZ$+8TO"
    "b{uQX?b~(Qr2Q>=ZSC(pdfkgKc@^C0p*4;onOEW>$-Fin8;|B=(V954@bN0><e?@XgqBdHv6G#7j-7dxoq6HotFY6q1v%Qk-"
    "+^v(lTPOb(rcD!6>Z#e^ShZmMRW`8)w74M96LNVPS!E<5vzh)#ChT7YSpl%WSuAR3GeBFRBJ05=@-~cm-DdM{36~T8IwznAw"
    "cvGOg`8%Jn&S@9`Nq%54p?Xc5SFVFMofvfZUwkIcCw&)Op_$B2hV`Lo45|-&k{udd~^!V^A|Y#gkiK{2EJ*-#0q_T^z>q{Fy"
    "08mh5jLj@Vqdd?QWV;{8#B+daq1zU`I514G(3MXkBe?{H`G?+P`=YZSY0P`q^uqb3r~Z(S||o_i`_9!0?kUR=bDO7qM@5o(H"
    "u@FH`1jZQ>~h5wwD*H4S6<l}ZeeJq~P)%6lJOx(LIS_n#2+d4SKWNc5K*nh&SCLcZ`G5aHm!2YPu@X>MPp0&&T55KnZT|mT<"
    "2VwW%hT1^h107mBYOv#do2)4Pmm*bCoSNWwKemx2?1_2{IodYfh-@Vc`wn(nD;KX`xpQ^wa+>jC(%-v6%DVXOu-YP6G!6IF+"
    "W8PMpQ29dR{XK-2^y7eG~%>$#J5EJ8~5GxO@<?VxVFL0)F0E|@A2G}1nEROovMaB^4|WiTM@4xH~*?$n*p$z#PTv9T^doxjE"
    "gWqS0kI|D0X(_86jBTnp|<b$dgM@veisl1`vzkrmmz~FE*)eVb-^q-q1`NO;g_4DqZ=kZ?t$DG;O(<{Lbdh9n*RaN;gn*OjL"
    "4?;^Wn;tb1;;?u7pw<Y@%X&e7*?Go=QUPpixYhY$-NE3_c#Eu>7)ULd9twO378@KxvF!-mYnS$7rGuG}UrgX8YGr{;2ld2p{"
    "u>({2oO|>@NIQFJ=36~GP%eI5NqxW5K%=9%z^9YQ-oK5`v!@O~VM$Kbiy+s34w8WDUxC*yrzQ<M@ynTY+|2f_g44JxlCpRkq"
    "ift~N<u2H%k&qz}TSoNaB*+9WX5wuk@FavfjgegrQxiSCGia`knVXWOhgZ~yHEZ5q0e#Y3!34g9Nt&MZQ4a`VROZZKa;3+3z"
    "SN2W?*dc?9V3p)u<Mf5A=DYQgQ)W=!>H41wMggf&?A#uH`+R{tR7=reovn|!e}3F+nOgV)r&<dU!u{N=mqZ?L1jj-CgKq*5I"
    "6ga*iPd(igVXlvv)9kFU2kLp`7R;@8HlE{gmoA0x&>Spx4$ZEnRyrrRN?RRW}k<a@he>sRckFzh8q)iZ4_wrz83`O8r_ThM8"
    "h*Ci=+RGQ6=&x6$}LhGOSTT~uaDM&Ry0T#%gTWmCX8mQrB!Y#}}($zy!t32{$ffqwN7oYEEP!c#mA3)P=kgdx}Wrn5(_bnDJ"
    "K3VaujYOP7NfWv9Z*<8?jr782YtW#wCEap$l;|XVC<tO?Utx+Rmi})gI6*WnzT6c|`8u+BVw$7`^(L#}3fLbV2gRF)8dWbC)"
    "sbXy*y8^mJCTr2RP^9WH>1=$<gJW{;z&^ezB@+*{sraN+t2;F7206gfE*j!lx0St9HMY{XZ1Fl_v|u-SvTH;SjhqGCr5I~2K"
    "Pyx)H~n*oIDv0L6+=){_2yXf5^6VH`14=C{Q8&auViub(5-MtvFTM#1QrTrMC|9^OZ{pOqf#Ucy``NTI?6{0K9~XD1`+rEVd"
    "wh#88v;t3<qAlBr4S!CO(sZiYM_IE|gWf2Z>LSqqS7&C88rJWmCbbOV8$NBtmJcP;3*fx2N!zhW{khh7afJF<|rLgC3z1{r`"
    "jY^76lGFKD;"
)

# fmt: off
_SUPPLEMENTAL_AUTHORITY_B85 = (
    'c-rlKiEi6Sw&<@A!Ud9G#F$mw?Ux5|?df|Po%@o^8{8Kd1TE1vCz7Zpr6it=|NWg)8;ja3FWpI|gGM`4u~^Hgv)8FpUq%;YR'
    '~6-Yb=|b}>SlEMWi%-l&7z)^v*O}rRdu6NYE#D<YvtW_NnLMrI*Otsa!Kggf#dk09p%K!v%m{nD+!5{CShv(k&{}nO|r=MLe'
    'GMh+}z0m%T1#&8;wWM!%BAKQrq)H(d@FA)e9^oG;l<r>Nv~-Kgr@C_S`&joxt}ZJ0wBwdcGgUu|tB;4&xw!A}{q*oBAa5ywn'
    'MkAWhQ58{Lja7qe#ap_&%ms$5mYq*<)ma<W1Ql*{F;uDW8?6iqv=7v&5_LEwve0l%(_%etCPJFGdaCbP1wrlZr#a@JMj(Fdp'
    'k<HI)VNl~_Kc>|ODRCdMnYPA&AZu_P_R5#d1)s9Zz^N+{u<4XT(-1l=1&uz0@!nmPw^%?$Ei>HkXW^-9zt=saVp5dGI;=`i('
    'v>2VP+BJ-FUVg6U>v;hS+Si;_qtnHDHXFSD1P$+cwQQ@dS^%^h8akop!(Vt=FNQCz@u*przpX1#G^ykWc)L3WcYA1p188mbw'
    'mrE06CLk`(C*pq9`N?;V0q-Imu+)V71ifuHCZ8oynjDhH0>O4>3qy!$pFF8hX3tLNB{9<db23!_2d>hnKhqA<M*S#z4^sxt9'
    'c1jF*U?%qr6;It<g2>c2b!PH1Kj(eMUNk+FdhSuj*z2ePY8~!xQKYIP=~b6L<}+%9n^o2ZldVP}rJ-_Ne|q+w*FEflD{47Sm'
    '-@vju7{x~lzH;usbBz8^K~)ufpN@sA}XeJp2dTn0fR)9Mmde^t$H3T(XYt~UysMPCjxUtJ?F!S)!{cg5wbT;bxhP_%Am{BOa'
    'KV#-z$K+zymItPRV<hw#J73B=R=7Ys*E5<PaNWeFYi?&=$u8nt=(OmokfCkWC@wHk5$Xg>5lTND@ylvW-MgGg{zZcP)H_`tT'
    '(J#NePNH`|zy7s&`^)Qh&^xSMJzYbetaUzr7<SWM)Klmhp~RNbg#N_vMq+hMq8G6hH6+OUH|K)UXk4TEys8#mt&zLL7MN>WB'
    'QyST+ZS#ym07j8T3r{L9Anm8F`>a<%hE+Nt$1sIYs;!#sn*v3{T3mo_yHg0fcDwvTWxQTchLOy5XbtIw<o3#<^WrQcmHeuTK'
    ';c_LKo|L24f$J873XzVOCv=6$WfNDVOz0IR)-!0)93vQVFct^-9A&sMc1?SvjeU)pccD0<v5itdh}JGFHupYGHh;SJ$i-M^o'
    '&pM^e?c>b)y3D<y+YN84C?3GArQ<=b;qAq@5ixb%6oZmXBLKI8YzqB2Cy4%TCF^_+F{;`{~5-x35mFt0hItad$P3}<p(wpSH'
    'OUdIYOPyy!kN(onxfn8T$)(Qxm`z@QLQ7)#&e9czXl%#1)tLb`Kjg8Wn)-ZJriJN703ZpUV&cN}>5g5_icLpHK$7%s|Tp4ZC'
    'tQb$}CO|voVg=|qT2vpQziI(If6WmF*c6KKY6^o!O6zNh!QKGH8Qq6^X<XbGfWt<&tbj2st`IjlLSa{c80!UNv;yg`szucT;'
    'Be#uIwR4sf$iTI)eI;Z=F2C?Aj{Wy27Tfb*nAg_fs1j1jPnF1&jxV;xbp$n<Lb;192gq{G+NJAV}mck)L>&8Gss9VbqvxylA'
    'SO_=|SFAE2z>|M!oo0wl%;_u)liIAsIG{F?0jt@8Ba@#M<lt)vKwAqgzyflNSxH?5v(}(#1&>-MYOjCk#;#doI=hcK8Q|IW1'
    'dc#oeUgGwe7*jwkR>UA1S1cwqP_YE%d__{HQMGKrf)sAb()N6zuGoMP#jp_d{8wN*K}20*Q@+h%=r4f8O#M1|!M3uqu}un9t'
    'a`Rxht6%J!WF<1sbq?J%aJHVnLscVy3w)GquA9ocn5}Y$k3<d!+T77B^*^;4?ry=LW@nKL0mWeMMz}UE0uLO?(H5=6k;1W3Q'
    '>NgNWLcEzcteJsatU{6i2D%@JYUrO@(5S2Sl^7OhJ!i7`rM4uDZyadyy<Cg)Gh<#ZwT}efx|%f?z)p0b(!&pzV2>D%-@N|&+'
    'w4v8(=V^%=oiMg&m`mwq#Z-FEC;U*y6;RMUSGOBN}-??Y-Ga~X4ST^76#6^>;Qs%L9t2M*$rE;W{HRc%OnPaYL>vtLb4SA-d'
    ')Rck7XHa&FU~<V^iydzs?M;YTr0Y9ENm)2s9L$mmeyL_nfGqU5Wm$koP?oZ(p1NLH@R`f%~Wm2su#X`Ua5G$d~V*vEH7YV=Y'
    'lbmB9)!0sDT7=FW|BHALQ*<*Wu{4QKxhr}OL_1)Kywv&Vpw7K~>pX60BxFcxn>?6fFYu{5Np{Y`3y87LcGeYrg|K=Tv41vt;'
    'b0BXFdp0kfl^5PU&Hs}|u;$+>nK$|cS&~2WbzhZAxG5^WzZqABOtjw1vECG@@YFs4=|2q``A=aNUwc*(dsW?bQZG<8QI0-8}'
    '0q~skw8*L;;Dyd$0(7Cd^@K|Vsa%05o56~M(u6{T@gA7SWQFRy!6ogqT7rm1aSn{QT=ABf-Y>pk@}gJWfdx(w;3zP_Txg;6q'
    'vC`&W>=xsRL(vC^`U$gHkK5vsFx@S33i5w;t^rOxFTx&ZFk0GCPI`8LoVn~xIQxNbq-uzE>V?0I2$r=fRA`_qP}8G83fNBUd'
    '}!eN-9?b08cfMjf+%*og~G}J`li=`24w5#X*8_V|vqMhJTw&<4d*pcnbV%^%5S&Oby{b+2bt-1tU9sUI-OAp);Y-FlkzHjYd'
    'ptAi=oAWmGvu8sPN#2@tvx#ulpt5M_g#3ORPN4@_+}V=&+=APu7}4SIBYt2w{we@eLh?OkpLC(+yF=bw%LeEa&>Gvgm!vv@g'
    'O&zIeE)Mn6R>0Z4<<EX2aB>=f;yH`N8^LaU*G%&^&V=z7d_klA^>Y7)@?mvMpxp<YM){8VX0oLCMBnI;X;D#!5&28nYl_`0O'
    'iMWYEa9HH?q8Tb`44@{%XcLx~zX4i8)l0$OlzuCCH))%$Ga1>MjLY$22~)F&mUx3}Z?d)5>+=QxAf}{F>=&dI8_(osG8<GcF'
    'WU8TWiqN*a5ah5pH`-johDN&ca$qu+P_kg%aoF9>+2m=b~GepmkFF~s|Eetu1}fzVD?(Ub^}{Ab~M9L+T>dIW($Lt!;evgF;'
    'V?D(MmCy8QRP?)^ecB;{Z?>H3ysn*QQ&Ul5|bQx6Bfk9$2KwwQ}??09h}DWg|RHTmM-*|A+t37gd2gd_Q2_j37H!it_*}d}p'
    'B{Rj#fXF`#w(va?<aor2l6>NhkAbH<OR!0lkrV4SRQ@F4f#9k*avQw6L*fryN4YM*l@SU6*p<qktQWVZ9yO!Mm<0ca-b7R^|'
    '5wGC#>pf@@tW4%zitOa1n5Z27^S}&ICRZ-7{Q7oM_z$e%3Lg`tO7jiF?tOR(ptcFDl@H?yD_CxRe^G@!0enwMt@~70NwwEP='
    'n<RN=#X)3+2~A>>J0v2OZ_zYzv)Hm|koqyn!X!!%(?G$xR&Elhkrcg<<v<xY5m216Vu6%gSJ6KKjSDoX`Fd8uD9LjWSug%Vo'
    '-^)*53DbI5Q?|#Rxe_Z!vduS1Ie>iG|fr<7PWg-T>1<I$$qGpranMl>5YSNTgqD?7Ig47M6Vp~JM3eUy|?l`AoP%`O}4gX$v'
    'Hhoab|J@;+~`1mbvOivMHRi5P|PU9Kd{q*i5_P;zqMxpEH6)D8rX`R_5f&YM)D+1-D)-=El1OInRikdqj0#EGj#jCWOLOrgh'
    'EGX~g8nfH0UppLrJwMnLEwM#%}Sd}`Vcy^|C)1l<FPyJQR-G-u=?OSm@%&hIdp-!lcAb<B-J)xPWz-HFN(vSCWzj=y7eDc<t'
    'sBzII|ZtY|FZeOG|zWGMAcwbgsD8;E5@G3xWzQrh+=q4va%dZC=+1!$3S}}Le51BDjZwsMQ;yMrB4kQ5)UhTpXJ3bpj;xEa*'
    'mpf&M+9Tq)t8Gve<ptmP+gXwK0ZQLsxKar$7{eb<MQP|8#Wi3RADmc}r<PxK=0;gU^W66mKXmfU4#EtS>%_}kkXNZ4C6t6D_'
    '5D0d94~ak*orehOk+E<eJlFi<d;J%>suFLU~+`Jr5JZ^91vtMJ+e=hX$tKVh%>FV2TC+FM}GxmzMo{<`f6TPtHFLs_nh@HX5'
    'YNn5QStY3Sk|VvkEuy%6e7+U+6f&p$CsE>^t~V&zHtxPq*0QDC|RYX`$R>)*0X97F)HWJ!HE_x^{pEFiK!l%eMX~SlhO+)iy'
    'mPTWYJ14Iij_wZT;S8d}`SJ~ql^8Zr;DRQ+}W?(?+u5-jxLMx)$!*0u~c0tu?cdS3A#=VQH{UhEBHECiSCKO2NZ$ltfa&CGs'
    'Ce4l=ESCwvZ+u=650+*VYdU^iMY_Q(BiTY<y#fE<61LNCL+V1(~!_~X{cl5(<{x`Rq1xo0ugDl#sYbZtK8?u`ZcnZI76PkX5'
    'CiET5SMCdL@?e2jSSBCu&G`p>`_MN(xcFD$;!kH%-`7^&ZSmgUMt!_2h_cKlUhJoyLz67ca_T#&9oSirXHMoM7WJaYCozTRA'
    'fQ1W(J%!|m3ST{gaucBEgSUfi-RY&K@V>a{dvt%``_3c{UNwsYOy+Z2&%1`PbHXkHT=Vz_}<Nl@ag5pA+bT8YiOhio1?`^@D'
    'S^QSes&GSNy>DZC5zopIssO@*osa@Zl$7*Lu_YnD@?*%pY9)hxza)FdxWw#{Rj*^H6Jo9ufmT%m~01_lFtrr;t<sF+64=ghj'
    'uDv?Z>N`{3bH>*)4>m>l1O$zeTw2SXh1(Iki{*_1e#7~tF4!3efw%icKS@7vJuzClAn#}FLUU@KhPW!6ul?RO7t@S+ViynV3'
    'k2M_*XK>XVp5Z0siAHF^_f873qbvIZ4VK)Ho_<u^f;ky(&d(O);=KkI~7m?j})+Fcqy;-{&J+3OW`c$5;U4uBT`yVF8H)Ueb'
    '`+K&?AMV#uh=f1bn&XM<7k{D8hic33zSXhi<Jx&p@xhX6{9dKWFg5?h(@~!oj!eCFcf&7_tx9CoZ^MoXzCk-mK}`2=-8VG%5'
    'pJ-)|9wud-N`9_h{Eq*6h4uqN55xF&$F$_cXFD$e&U8fZU=EhVhc<>H%UVej6KIqEfTl^aTAx2APj7udS32$nQce;?<P>e6t'
    'e#fMC#+VkDP;|^(pMYe>3U&of@;@pVFB9lgWOOzf}Ijj2yaX7O&NB_WqDO9{2r`#|5HqjO_RiH|KEgE+6pa23%xn%PUNJCIf'
    'U4E{05Wa{B~Yg;I*&vGe17N)^?Ku6E$-0$&$>vX#STI6Y{FvtxgvDZ!71hr-1xDS8=VSKaPPTtV2cpjcXNON3*AGEFEw;wyK'
    'r4zo)kVdyF~tf68h-W?pbsIxWfo$3tDV;cB=LZXcL#IZvX)5MMPh{j=T`EeYENf=Ydj{P+DQYiETY6U)xTrYJK>vvOU{KLA;'
    'JF8Gm=!fVv?}+$*pph`ayQz`5J8L|tqIG6mG^=Zsi@MK0iU~1!$}Ltw(JM;`xLFHx`N7bZOrkw*dvtFKq;0)ProUtQhs?^Zx'
    'bdz^_hxzzVRxFEHb~0EL=7+{O$X{{_s94c9;EWnV-vf`1KolRXi38vQ^l_&XB)oTuLIr7b%E!)LA^mHgM3iXiC{!h5!so`Uk'
    'FD{LFpBXT@pg6F9*Ye_IGvgH1{D*==}D98jVPgsi_VsQKl~2`)aDFuh&a*Oe&});NvNqH&fdV($->fLoV6x@=o+a*zA0_W+3'
    'X{k+4QJbeASEY;KT!X0wfLC&nE~f*<AKr{_m_H`D-Roqh?lid<T64E8|HBR3ZQ(O@Ed!HNXO7%B*&hG0`XkLbFEIfIsj`HPD'
    'SY*)E4#Q>kqg_319^=X&{VHCy@4FY0?iA$Uy@^UNo0^G4k!zfFlB+Sz&vGOcPEr*blSgz%TkJ32~Zk8X`IV4i{yWa{Gl`e6A'
    'v8%f*?vq{cZVv`0-aVAO*PC(htHB4F-$7K@T@mUd>2!ck8G4y|dTcRMktEx^s9*sq6D8yE4fm3KNKD-~F44&`61@P9UTn_`q'
    '_3hk^x;gJ*{oc42qHn=z54^()Xn%O67>816w242VNs7l1BbyKy!wH1R_0_?;*%FV+*z-_e^PJzuDtw@-haL`%4)zB1=3-TTi'
    's#y)FNje$~~D(N$kM(!`LRa9a@=h!GAWjvpCCxz#|}IVnV3v_+afuiA_l6k~|HlZ$)9`5!WBc6d;#vPF>WOVumuSa0kDuLfm'
    '?R>*aua8b9#?5G(Y)QVuiBx&B<pvwfnC=Vd=6-K@~p1l*DNa3ANNmr?lY><HS&JYzFRQhf+qpa>{Qr@6L5x@;LFr2n=B%gzK'
    'Q?2ecPN(04pMjQAj)=|H3gYk4Gi7;<Ga)Ulo{I?)#2CD^g6*eT34(DS%-PIkgZM~gGrM;4}XLsJKT`V7EkGvf1hTYvK(v@Q_'
    'bJMa!R&&!L>WQi+TRl1I$yHCDdh*p%pq@hcL{uL{^+8l0MD;;bA4K&*R3Ak3K~x_^^+8o1RP{lrK-{Y3Hz=T6dU9icE{I9%L'
    '1dwJaHZdHfOW@sN7KUS*30FrnghO+GkM=bXAtY<OG?!h1Z8LNixrp>GA|cMLP~zL%_oHPdyC&CX94>l{1HUyd)hzR{iD-Ay8'
    'WZqKl=S+&_9O#BhkCl`Xf{;*Loz5R<89)Jgr>ol>}P3)-Toir9^vH{hsdvQZHnEKa1SZB}qn;EVMH>jftO=Aak<Ri<69mNs>'
    'FR??++gf@Me2+{$7S21#zGS&rJzw5pbj1%aM5xz=xx#LFx2GAk`<zud^(nfku$#Fa?hVWC~m*k;G<W+<uyx*@9fSEdim`!WT'
    'sS7+^9fkm~oh~B;%$qG_eIIN8Ex*KT$chnXafbr@g)$CR!&{jbXvO1$XGrV9pMY%uv10bQRwO@GG&<DS3P27Ao6_=unpY>fo'
    'd$DoRl7tK1Hdu9?QgM;Uhi*E-==+KyiWjuF`OcdB-p6<R$3-)}(La#-{QJ>=^Ah}kC8tCgxTwsEGaANAm>nT6otdoLu4!Mf>'
    'Fl|A#<RyJ8S|@Wc<nFGa8S=qpZyK>luXUx+4vdPE1DKwer)O~l)%f&`t!3>cH_k}z_&Gy<k=~2Yy9kUakY|{Q$9Nt54UFqzY'
    'a(CB<2O}^?-n4K1nD=h&%(sO4jcO^;Rwb)at=4`@cQE<u}=YEMroBHzAHreQ!{W`EvP{IPBgwsNwmT;}YE|plx8HPS24AyB1'
    'VJisjWr5Ft+x(1AxCEKCSXX(BC@u8_A*Vx!V+&QW`(XPkSknXS?nssI4VHy@z(^nn2~97Cx=s(BuLfcg*Lg%@!M{F>Y4x?MI'
    'M(=XW7GgZrP_Ypj-+q$ri>%x3viCyx^DQ|3ajl$o+n6JB)fgu&hxTP)F-^s}CLMlZ0_Jzkz?%GKjkszUQ6j_O7yG|Utc^KJQ'
    '5@&9f5*o!$8f1jTQQ+GN%?Tl3tywe<9d{)9<XK_oOMoT*P}x`u$x+a|%<n$r))IhwRWp8tSM+s~e=e^}1|qyBxafhw^5vEtV'
    '~TyLRMM)?*X3HM4|ua67fNynrW!&Iplv`<8igSVU25e4Ay#fVX_^r$^;0Xz{nU0Mc<0y-CDaSSMzv!%c5Oe)yoiRBX=(HFv)'
    '1x@bs6w`pqXVqVe^8%#-opHG@4q&H5#tWa6N{rFkE}#iVN3SxVpkM6``aE{Y0oHLMsspiO@xa8X`0hp?nCvL#P}=+YpKd(=o'
    '&_`zxxcpF}~NCP|nQE2FWW$3bQ#X`Fg_>|~%lq_Iz-$jfu68F)$TJ6@hTnPb7X4E&!b)lzs$dK^WzR$Nyzwof!tM5+_GF+oi'
    'Ps3DUruzR!^aquYp&Uns+D)4Y7u$uMCm;+aAYrNzLHB@$k<;fg)V|i7bVE5HUIr$(&4M=SvdAakdcku|t-(c+<tM!uQ{$(8Q'
    'bo6EoW1Ux7+cFFre8<B$#N~GCnkF<+$}8a`6s`PMb#u{_?eu5VtMICz<C?<hPr&ru+2-3Dpow{gE~Q&`QSv{yswe<Za2bOTk'
    'N)=Vudm<y{O*5VvOCN0a?qE|+xvO-lGiGP^Y=_#Q6^7DjPaT|yyp{d!CbZ`-q6(=T<c@>I0yD!@XK-emFGMLtLLE#Bc!QS)S'
    'ZgGLRN~#B_kk)00mwfs6N6CM*g}-A5m}+i(+V`$0Xcw6AX2{1DnR`iqKDBryxf4hRmulWL#T6mH{FS5oEk$rN{b8p%7HQJF!'
    'I4qYR`15~W}l@QEAd3H1Xf#A6!k1vl>H9rvMYX{G(`^C-You_Ep`@_n!sNJMSh1BOTKh(^S<;wYn;6C{ZRKO*Y-88Cg{_Psp'
    'IteE6s?)g^aqZ!(FVOt)a9O*en4vKb?WoeuM4<$h!*tzR@PGDg-Sz<+*owzO~AYiN{_uR~}^DxUCKL)cUPLXr8mB3ypI5wd`'
    '9J&Jvo<(*;!QKT0Kk}kD&-?^Ll%M&jPhu+v`^e1`$0LcC1UXF2@nSC}4sjAYN~6^CNE&B$WCzhE6f9qZLX>!^<AFU!BhO7z&'
    'v(K!wlb1a-y<MRi3=;~*~Cjd+lKW>oGb+UEwudHPwdQL*S6`~g2TI)58UL<{O{6&1LIA*BprA@#qCmQ-Sl^7gR(rs;4o#Yuw'
    'D7nk?!C^lm|5jg|(=LJf3BDw}wgRACWcwsWRD%8==2&Es|fDu3aeK8*pOU{I{5OpWt1bQslROZ_fVq@EzpZ6(!qg@XvQ#L@q'
    '$TbrZR`pnM}|KKYI=AHOp<KC(b@>Hvjc*$d`!wL+;4sED^v^Q#u+<;3jjXm&&Kr)yBQ4H*<BZ_5=^MSU5`NXdwvB0!}=bqX{'
    'wP@_Nx1N8~CFHoC6?+P({4T4VyH2J-BW+I;87Fx~kt1VQ>A%dG9+khdDg!aqP?u*b#L0y5$Jz*%hxbcFi`Yiu-zqdH7F)J^s'
    '+3{mx&!UN*6{d+p9U7z*k0FvEjodh-ftyn|p^=Ms$fPN##&+tZloHzyyqr+bnByG&0{hx%7$M6>cmF?}1|Ifze|!BSnr5J|@'
    'RS^&#8joW7=i#5q6p|)TG1BhGAGK22L_Vo*+FV2#BxI)tR)IOKTknoCd7$6I}AOrwun!%Jfm)uIAIcnR^of3?ZzJlzNdqn?s'
    '62svT^%w#kMj6rTGlu#v`y4wW>Q>dy^LswfQu-k6mc=cn6BGcMa(PJ3zF-orEd6EX2*`+`FmUmyae%`)-Q7a}c{}F$zK_%s_'
    '1*U|nS~*zBNnQ71`)Fm`;<)AGo&i04^pU^y`$8FA5A^K;P50L>mvi~DKmQ6#;C1gU#82_B+A8<i(N&wxXPAthcGCe(9$C$c?'
    '11oHF3IH9hc1y-B|jvt1$<0qb*lQ4j<T<4J#_=ND<COq6YyeHwIn3Q45NM45`ln>JxwH_k@`}okO5`*@mq~O+gc9UP2S{axD'
    'v290LKma}BB(`HO!XnG|LI=d1<7Zixqy$7^M8Ib9g3toxK5-n!emYV3C`$X|$j^0bkHmyTDKMYRa)Z>*<H$-w%d+#B+F&<<5'
    'ecS`?^vnr2Jj~fs2f@tP0}cdpG*Kg8eUI9ei;9Zw}s>BosA2-=MCN(eqAouwdQx|rFYA?t+2EYRkiF2b;7;SPk#MD<aggO?I'
    'uA7jO^GCVn50v;#h%0<J^rLngTJpK@@`(?FGb3tk_9IFvhb4Sbm&DnQK`AXjXqb3Em+Ces2<tyex@B+qSdN0<jl|N#-YZ3Mx'
    'bF*h%VQSa0e_ahxYnLZQ$KsFy{4n7Dc76Xy>n!M*T$3KG0%tMY?^q4;dK2Z)g&og~M_sxia{P-TccCPPJW9-_&+4Z>dQEnrz'
    '^<)rG0&Cv6%K!5d)0Mb8#Kp!>0J+`Am{Wu3>F^EV;Na}>4mAjUgk~j(Mg!*aj*s1H$&~d#aif!MeBy{6EMu{5uUrAs-z+`+P'
    'YPG;fw1Hl8n&){Kft?tHgytzFU|0LT6N7vVk|4841}3=;Dr@feDam}t4k9Z_zK*~=&QQERwelTbzQ4mU?foe^$9)Bstp%lMe'
    ';UGI;p)c4y5AKshi7Z<QfbNk<*FXc-F+pxz4xH@D7P6%2NL;?2ZGX%teE;F#63OG%N!4g7WX~vC?W}o5-;|W1WZp**wWk&Nx'
    '&TcUro8)iG{y6tpXE^eIMi~z=_&kl!Q@|#}2jq&<(uA3j++LV&POt=%wh{i9OqOToU^B*O07x;q?@>%44fA)KA1KOo!f_uHi'
    'v`2JZSBi)LZsYqkey$UVTj2$bGUpnBj}-4!z8Yt{5Yw1;R?purtP=^R0nM+{^)9a@oN`#^V5>}8o}du~d=sI)yVBt95TUhE{'
    'f54vp<f*MRg8dw&nyk3%qsOtv7SEs{09>-mT=sb;+2dqjz2>c*R(9(>9zz#u^4J@BfFgC4-fQ?D=fJR_pCT?s|LZGgjX4E1+'
    'i_`t8ggAiAqX|)q{sy5aL?{ysWGsKO3ze1kXN(ec(y%>f18LV#!7GN)`%akfI9XH}Tx0eDzWna#!>aM!VpZLMEkY_;2$kwY#'
    '6$MUV*VhxdjC=FCTQCU^C0yint;Fn6V%TFFY>+6qjqfDATMI#hdu>_%xUIQ%gLxsa!{156cE`<o|vE?@00w!1uO75l7^0xQe'
    'cG{@uDb0YXK|;u=gF;_2bYYj_Uvntsu^wEcHo1Vw%#B#+moT^!yljJq10l$~lImh-3Q3Ah`w0AYrf*UxtezC_a+%#SQkwM6t'
    '#U3~?;U0NKn!oet3K2F0p40!6W+F13bf1Nc~>rJ}xCH0_g6D%nM;aywj*>hZ(bO`<LVHP`X2G|JL63qvqibKCV|*K#fDM^2d'
    'KGz`5gbXZ<+AN0H^aH7=l!Yt0CbO(t(`Bur}_6`L0`P&34&h!oG^We6o7m+lwT`)&eHz8>j2Wb{%GzabmGB&c@2+x1#UgFz{'
    'j}bmu?8ga>9TzvQLhqZ9w|mI*@Mb29oEWOT7)Q1dMFs*E!w6C3-HP!#=_9<1X#;xjs*l*a7ftGsZ_>jgzhXg*-6tNXwiPG$A'
    'c_<OcYq`}oJq%xWj8r`7zKuV;8AQPGz3&j6EAc9JPRT)o+u_HaB`qV2ZN##+Y7=lO!CZ062Qvv8&QD|nOi@|@#)C%TniEE))'
    'yFG&El<&6$*GPaMfVmN!JvP&#8HFWBMX=Nytx`YHE$7jGiS7bz-_NZ`fqIun826hgYZk*vb7gNEiuM&`qYVo5W<1VJzmI6*I'
    'lvRPpRmfgh=`J@Z3#WAbn=t&C^Ukv~6`oykJg`XUwUCZfUy&F~VLWS{*I0b-^K5EB_Nc%YZrhl%m>L9m!;fqiLeA!EFJ5I8n'
    '$btCf5)Pu-)iFW8%Q(2}hJ1^B+ErZ#~x1dwi^Yz?hCpFk%4)vz|e8(FwmNo(oWsSa=ogUHVu%itP81gMI+V?GwMi&E{R4iJK'
    'F+M#W6g`3R92pW3=lF*Lu~~(>EBb>j@^~*sVT*|DkuD~F&#-PKX%2Lv>ZplJ2_PdIHGGgf#<bYkQ+04f@?w2vDwLa@+mV8^<'
    '8W=;3f-!F+mavTd8m?W-7Qf?e{#o4^tVrhX0Ds$wiEk)7K40DLJH=RjgH(n@)8W!PV>kCwKlTtJhD^Jaw(Wmp&fwK@B;gr6r'
    'np5+Te!-eY6A}_lF4{<PN1rgrGtX=1+z=XtFoFjmDNm5J|HDqt=`tAPLz1zHO&~vvJ~E0i}T0neS5D1${4yQ^&S45_@Tq9Nv'
    'O>P~79w1Wq313_U*PG(3dMxkqCl>df~&FOPggRzGv19FW?}NuFf^iTog^1kY5&F-aWPkK8QDY%k70$v%Y3UmJwm=<OWgP1$#'
    '3<UzPjj`02C`3^(&X^1|}pZ21CV!M_@Q!j|(FtBWkq?Cjti=xD~0Lw!=$pezxmX&zGx8W)9Vml2y;-rBe`pLHzVSN<3ljD8='
    '2c3mEp1TA{0ju_DoDkb~QZLKBAjl&Zy*5FXdJ#sRSs8Wx*tZ=A%2V67)69LsUAW&B&&hFaLkZCXs*<SD;%SMFD`2}%Im-bs)'
    'LK>Z<%}J7+1aQ%P5quF3i<Wd^UW57C=vrdFuuvGDi=~G1Wi$@o_KZ_x6^PpdooZ&Z!srHIhk!7gOd3siawnSKOw@iwuqyN20'
    'NF&nBtKT3=6twn%P)9v5qk)sJg-|CYUS$%00)tu09*n`U+Z+ry%j@AE;#~)x3t54W4gcY;@~6W>jN`QN}|0orv?420Ml{HWb'
    '4d8)bX-5vr}Gcw!a0gQu!(nKMadyej4u*jAH{#gL;%*ck5jT(-^J5Xl|%T%zn=9z42etghRtf??NJ*B8*ovYFKrtihA{p*L!'
    '}o`^G&vsrfrllg63!y67gzKP4s;1lUlt{0Qp8VyN9+1xw))UR9?b1bV+wFxZtMqlC1@Cg>^DUCRCc8hY^T{kP{aa*p|E#GOD'
    'CoT<k%Kn6%x<66Y-N|MWDzV)xX3BQDRAMM`+(1l~O_Bwau*0=zsDCP3c8s;|I+m88#DiAiVlaLnSRIKi>#joApFHWQ42Pmm4'
    'TdDZ^Wz}usX)-b7}PctIl)gRrQlyqw^*S3jDImWnVcDTw$_l`i=~#XK4VyAy&8)TPk2>hT3wdw*$Vdx5E*1o>SKPiOJG26yk'
    'Y1Zb7{)@{FE&wp@$i-^wZeTGCv+Ik6trmm(k|@X!1e7=$V+7QBGm0v6H*b>Z-2xpX(OcRM5A&jY=FLPS`RFG?&4D=*q!?UsM'
    'AG!BeFsJ_8Zs`tTGI^*`YYj$@daK|5{?OWeU4o7LqdjKaJG6720wb~dn@ta<1iO9tSDBGD2%I1Hl`*w;S^2F{XMscj593^64'
    '^0LERM65N^aJc<WK2#JEo%R=hAflUHXo<qxzvMi4+8U{}6#93-t>|p6;4zbDJ<E8unA<x^u;s@u0495zmyNa(rtH7G)4z|m>'
    '?N}Do33C4%29?dgX!!O_aM!v6%iCB3W<g<RENAOZa-)*tL5+LaoCY!Tiy?hH)vUfkmr{WT8wyMefyt||hDa0xTn>egOsXmdf'
    'pKSN0v{N&HkwOd?)nKsAo*s4)m_X0<FN5F41hV&Psz&TPI#=IQE9!9LsNk=>^voumn{>5T>hc#LT)8agZJP8yyDq_4B!p(2I'
    'q_!LpUaPRkbktd(9-1V=bwEfo!fCoHIKs$tK9x1;0iXts;1kO)WZ}hd?Fl65;AnoD@==FrUjph~OSwO}(sZFf{=4#vuWl2sF'
    ';QO;KHVQ5nrm3q@}e<|<Vx1Ilbr8b*DBC!PaSWlEAi2SGWia61F%XuKnh>AvL8m`i5WF*=0#u>8>-C^)O4EVvC&Nbj^}Zo@n'
    '#H$yiaaHZZV*_Ay+Bn=U&(X3qaM2eX2N@hA>`oiE7OMeM#J$OkpT@o`B;Cr6>m8UA<eLy|;b}apfOm`C*?~ZlF9icK>?8>EM'
    'Dw1O>(qk*y$5wQXt>_+G(L1)He{99z*oxti70IzHLylb;a_q{GV^@Y8yE5e1l_AHj3^{gX$gwL!j$Ijg?8?w%SBCCgnWHxa9'
    '%FO<F8c>hV`QE)-Rq*B0(*lOH=nLSi-B1b{q_oTSAaTMpcyCGEoaHdEPtW-r}Axh{r`R<%Zr-Ks=vk`CyW2{3Wm5V7xjO?`T'
    '74w@3McP;Rgz1{TVgYm;dMnzs>8iyVff2>*HTrJ^ZV0gtsW6YoZmlUF7qk8QW%K=^dGlVNTffVwm=khX$&wgQm<20`GY0UzU'
    '(f<%87o=l8-^yus|(CR4fe`n&;s^KO5-Nz7h+frbUoTfE@Lq`YTPoPkxh_imPJ_w316DzU8Eb=~@UN0l87$u!6Fa=F!l{%+T'
    '&?8<U&J9WE(tr|O;*?EEST~{z3x@PE}cOe{~S$aTqJtvUKypXKkX+~bAk^R6}<hEA(ob431&!MFkqU{N$0~K^D97W=eLPpjm'
    'J9{Ek9*neMr%ep;$w;=*YvfyRl*zpHhMV?V#lq6xuC7eqtyjWe?#qRb%Y@}@KC!DCI-@N=2{^z%|M~Xyukg>`K*>Z$1lT1!P'
    'vSMdl?Z_6IcoEhIi~twz|-o*;3sgp!Ea=Fe8aS4{;Gcp{a1|ZC42E)X4<N!uP&c4`SV2-omzBy`|O3Vz_>R}q&(|{fp<}%zr'
    'qk*fL!U*jj^0?+^vVV8OkfxFpH#cI(8>aDxf7O9#xt`{eDO#FI4Ej%cYW2)wEs}B9AmTi$7sXwPsph)`(OxpZBBtJLl`61&+'
    'wvZ0MD_QPc*Dd}dIaIu3JBbSF`iL@!^y)bcT_6q-6+@gYxCUY$|bPEIa>FU+c+xxLr4Cw%BKfns+e$KP>?a3i@{UE}(5Hz!W'
    '>WZFzlcnpNWz<<v78X4@wT@G6EE<$WfsM2T7qMmJO{*9Cbu9JFBl(}*2Ct*Z#KS_!0Sx)9<UJ|)k5a6W&VU8hUagsVoOuQfo'
    'LObzOm!}UC)}&g*j>p}wz@K53>Ns$XYVom}!6Gx$`Lb>P305(V_vGzgBSR(0LyK_=q+3s}x!_YiSS`ma%hrw6#Jlc<`>i{@Q'
    'b)-N3rb+Jfccb!O9@P8upimbq@#@+%X*NnvcDOpV?j1JVByVTj;xLc^Y>^m?5vM+z#eG8xF0&zG#8_o2PXcO#w{?Pc|GGjbA'
    'j7)J{}|qt?3LI8vr6Tl@E_|kD-%KxBx}<o&&Pc;0nrIQ&XP3w=*bV!?uOHPWOF^i#ISz2GCXE{6@6Qe9rg==9dybIN!R4Zq2'
    '!&IO{+{n7<iMz*n}iJOcDZ#z`T9n7>JpuF7i3azq{)?Qe#;gilW=crptU&D4mSPdMaavTj>65y}Y*;dcz&xWa6Z@W`WD(M8q'
    '!oAm_nBpg#J9C|1dPX_C@F*#6S=heJXTM<060J|_*6dmHmb;H(vR&GGmQ=@|Z_^8e_Z#xT{XX|N=VMx}PlD(aaa2$1n+!UF7'
    '+v*Z51D>{bdjPPYd;}Zq;ze-GD3N5K+&hEM`ECPBY-=ochge?Uu`v_`09I;Zk&w<~wN)|==_a;tZ<N7x2~#K$h+A#_nP>dop'
    '-v13_Rp%-@e))GT*LMR)r=FNWSoF*al$o=V-UB%5!cK!`jmwA-_hH*dwXrymzVr}1k82On2cQh$N?Or*I_%CYuvwC*Q-ipDh'
    '0-e)Sxb6KwzUJ6^xT@WwJfZpWbOofnxXu<|m!$JAgm2e6b3p(bqpI*&QmGn0+cVf|teqG=4|iqN1wkSAz5E>@pQJ2)hIKt8k'
    'C4kO9vrdBMeX{TU`p-IKsM@oY_6^VnRG&sI2IH{&Fw(?adXNI!!lq|s?e?{deY3qWc&*47&|p3w<=%Ow)ai+^fsJ!#u6sDa}'
    'hT?|!Vx+W&aG4T-H-(SD^uk20n_n+VWwfOaQ@$;|mvNyj*zZ5^GZxJjPEU{(9^&NKC6Wh9ES1ya044l0<DdwFKG1OaoP}<Iu'
    'c09ovlQA9JV`uD+y|F(IfP)^)pvd_vPdbXQR-u*jR_^-3>_GuVf5@rGy3V(P*p`nxp@=NT5P8(NX~I}IZlkanX?IX#UhaKva'
    '3~aW-dJG1(T|yNsUQ1kLUSvRb2qo+$aZquBfb--BoF=Aq0|m+*N-gU&EZu_BG-zXILlH>JoKP6AJiTI?@x2|>u9p|vOlFCxN'
    '&Z~S?b$PW_zKPWJzv0PGE(pWBC>hJqr_@<#|ByV(2)s;2|eT5`iY1Vq7PWexHg9#WuZbY+Dpa=}`9MGh^4W7nU2Dr#NCV^u4'
    't2Wd7uHaT5&Ub-h^g9Z-;?(}Keov*g!vOi2CXqL<-CFB{K#9cy=+gTDMdV{`Y+#ojY_vKv<6PQdy*7s1`RVD`?%)w<Jq`+*Z'
    'baAJrP=bL<_PiFpjmffq|JcwNQ^Z9ie=nFcyZ#qWJUi=oKXUl0by1o7X(t-L{'
)
# fmt: on

_AUTHORITY_BYTES = zlib.decompress(base64.b85decode(_AUTHORITY_B85))
_AUTHORITY = cast(dict[str, Any], json.loads(_AUTHORITY_BYTES))
_SUPPLEMENTAL_AUTHORITY_BYTES = zlib.decompress(base64.b85decode(_SUPPLEMENTAL_AUTHORITY_B85))
_SUPPLEMENTAL_AUTHORITY = cast(
    dict[str, Any],
    json.loads(_SUPPLEMENTAL_AUTHORITY_BYTES),
)
_LEGACY_RECIPES = tuple(cast(dict[str, Any], recipe) for recipe in _AUTHORITY["recipes"])
_SUPPLEMENTAL_RECIPES = tuple(
    cast(dict[str, Any], recipe) for recipe in _SUPPLEMENTAL_AUTHORITY["cases"]["new"]
)
_RECIPES = (*_LEGACY_RECIPES, *_SUPPLEMENTAL_RECIPES)
_RECIPE_BY_ID = {cast(str, recipe["id"]): recipe for recipe in _RECIPES}
_MISSING = object()


@dataclass(frozen=True, slots=True, repr=False)
class _Fixture:
    recipe: dict[str, Any]
    detector: EndpointDetector
    context: AnalysisContext
    exits: tuple[endpoints_module._FlowStatementExit, ...]
    normal_inputs: tuple[endpoints_module._FlowStatementExit, ...]
    abrupt_inputs: tuple[endpoints_module._FlowStatementExit, ...]
    allocations: dict[str, object]
    input_snapshot: object


@dataclass(frozen=True, slots=True, repr=False)
class _SupplementalFixture:
    ordinal: int
    detector: EndpointDetector
    context: AnalysisContext
    exits: tuple[endpoints_module._FlowStatementExit, ...]
    arrays: tuple[tuple[dict[str, Any], ...], ...]
    allocations: tuple[object, ...]
    input_snapshot: object


def _canonical_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def _detector_context() -> tuple[EndpointDetector, AnalysisContext]:
    detector = EndpointDetector()
    context_spec = cast(dict[str, str], _AUTHORITY["constants"]["context"])
    context = AnalysisContext(
        file_url=context_spec["file_url"],
        file_hash=context_spec["file_hash"],
        source_content=context_spec["source_content"],
    )
    detector._analysis_context = context
    detector._flow_has_static_arrays = True
    return detector, context


def _array(
    detector: EndpointDetector,
    value: str,
    *,
    allocation: object | None = None,
) -> dict[str, Any]:
    specification = cast(dict[str, Any], _AUTHORITY["array_fixture"])
    binding = detector._flow_static_array(
        cast(dict[str, Any], specification["node"]),
        [detector._flow_static_string(value)],
    )
    state = binding.get("state")
    if not isinstance(state, dict):
        raise AssertionError
    if allocation is not None:
        state[detector._FLOW_ARRAY_ALLOCATION_SLOT] = allocation
    return binding


def _rich_array(
    detector: EndpointDetector,
    values: tuple[str, str, str],
    *,
    allocation: object | None = None,
) -> dict[str, Any]:
    binding = detector._flow_static_array(
        cast(dict[str, Any], _AUTHORITY["array_fixture"]["node"]),
        [detector._flow_static_string(value) for value in values[:2]],
    )
    state = _binding_state(binding)
    token = state.get(detector._FLOW_ARRAY_ALLOCATION_SLOT)
    if allocation is not None:
        token = allocation
    if token is None:
        raise AssertionError
    entries = state.get("indexed_entries")
    if not isinstance(entries, dict) or tuple(entries) != (0, 1):
        raise AssertionError
    state.clear()
    state.update(
        {
            "node": cast(dict[str, Any], _AUTHORITY["array_fixture"]["node"]),
            "logical_length": 2,
            "indexed_entries": entries,
            "properties": {
                "endpoint": detector._flow_array_entry(detector._flow_static_string(values[2]))
            },
            "length_writable": True,
            "extensible": True,
            "indexed_unknown": False,
            "uncertain": False,
            detector._FLOW_ARRAY_ALLOCATION_SLOT: token,
        }
    )
    return binding


def _allocation(detector: EndpointDetector, binding: object) -> object:
    if not isinstance(binding, dict):
        return _MISSING
    state = binding.get("state")
    if not isinstance(state, dict):
        return _MISSING
    return state.get(detector._FLOW_ARRAY_ALLOCATION_SLOT, _MISSING)


def _padding(container_count: int) -> dict[str, Any]:
    if container_count <= 0:
        raise AssertionError
    root: dict[str, Any] = {}
    current = root
    for _ in range(container_count - 1):
        child: dict[str, Any] = {}
        current["next"] = child
        current = child
    return root


def _static_object(
    detector: EndpointDetector,
    *,
    nested: dict[str, Any] | None = None,
    padding_nodes: int = 0,
    cycle: bool = False,
) -> dict[str, Any]:
    properties: dict[str, dict[str, Any]] = {}
    if nested is not None:
        properties["nested"] = nested
    properties["safe"] = detector._flow_static_string(cast(str, _AUTHORITY["constants"]["safe"]))
    binding = detector._flow_static_object(
        cast(dict[str, Any], _AUTHORITY["carrier_fixture"]["node"]),
        evaluated_property_bindings=properties,
    )
    state = binding.get("state")
    if not isinstance(state, dict):
        raise AssertionError
    if padding_nodes:
        state["padding"] = _padding(padding_nodes)
    if cycle:
        state["cycle"] = state
    return binding


def _normal_exit(
    env: list[dict[str, dict[str, Any]]],
    value: dict[str, Any] | None = None,
) -> endpoints_module._FlowStatementExit:
    return endpoints_module._FlowStatementExit(endpoints_module._FLOW_NORMAL, env, value)


def _paired_arrays(
    detector: EndpointDetector,
    left_value: str,
    right_value: str,
) -> tuple[dict[str, Any], dict[str, Any], object]:
    left = _array(detector, left_value)
    allocation = _allocation(detector, left)
    if allocation is _MISSING:
        raise AssertionError
    right = _array(detector, right_value, allocation=allocation)
    return left, right, allocation


def _late_scope(
    detector: EndpointDetector,
    array: dict[str, Any],
    padding_nodes: int,
) -> dict[str, dict[str, Any]]:
    return {
        "array": array,
        "array_alias": array,
        "carrier": _static_object(detector, padding_nodes=padding_nodes),
    }


def _expanded_scope_keys(scope_spec: dict[str, Any]) -> tuple[str, ...]:
    keys: list[str] = []
    for component in cast(list[dict[str, Any]], scope_spec["ordered_keys"]):
        literal = component.get("literal")
        if isinstance(literal, str):
            keys.append(literal)
            continue
        range_spec = component.get("range")
        if not isinstance(range_spec, dict):
            raise AssertionError
        pattern = cast(str, range_spec["format"])
        keys.extend(
            pattern.format(i=index)
            for index in range(
                cast(int, range_spec["start"]),
                cast(int, range_spec["stop_exclusive"]),
            )
        )
    if len(keys) != scope_spec["cardinality"]:
        raise AssertionError
    return tuple(keys)


def _completion(specification: str) -> endpoints_module._FlowCompletion:
    if specification == "throw":
        return endpoints_module._FLOW_THROW
    if specification == "return":
        return endpoints_module._FLOW_RETURN
    kind, target = specification.split(":", 1)
    return endpoints_module._FlowCompletion(kind, target)


def _deep_ast_decoy(
    detector: EndpointDetector,
    *,
    allocation: object | None = None,
) -> tuple[dict[str, Any], object]:
    specification = cast(dict[str, Any], _SUPPLEMENTAL_AUTHORITY["deep_ast_patch"])
    assertions = cast(dict[str, Any], specification["assertions"])
    decoy = _array(
        detector,
        cast(str, assertions["decoy_value_after_projection"]),
        allocation=allocation,
    )
    allocation = _allocation(detector, decoy)
    cursor: dict[str, Any] = decoy
    for ordinal in range(63, -1, -1):
        cursor = {
            "type": "UnaryExpression",
            "operator": "void",
            "prefix": True,
            "argument": cursor,
            "x_gt_ordinal": ordinal,
        }
    root = {
        "type": "Program",
        "sourceType": "script",
        "body": [{"type": "ExpressionStatement", "expression": cursor}],
    }
    return root, allocation


def _build_exits(
    detector: EndpointDetector,
    recipe: dict[str, Any],
) -> tuple[
    tuple[endpoints_module._FlowStatementExit, ...],
    dict[str, object],
]:
    builder = cast(str, recipe["builder"])
    allocations: dict[str, object] = {}

    if builder == "boundary":
        branches = cast(dict[str, str], recipe["branches"])
        left, right, allocations["T0"] = _paired_arrays(
            detector,
            branches["left_array_value"],
            branches["right_array_value"],
        )
        parameters = cast(dict[str, int], recipe["parameters"])

        def boundary_scope(array_binding: dict[str, Any]) -> dict[str, dict[str, Any]]:
            scope = {"array": array_binding, "array_alias": array_binding}
            scope.update(
                {
                    f"scalar_{index}": detector._flow_static_number(0)
                    for index in range(parameters["scalar_count"])
                }
            )
            scope.update(
                {
                    f"null_leaf_{index}": detector._flow_static_null()
                    for index in range(parameters["null_leaf_count"])
                }
            )
            return scope

        return (
            _normal_exit([boundary_scope(left)]),
            _normal_exit([boundary_scope(right)]),
        ), allocations

    if builder in {"late_direct", "exit_value_alias"}:
        branches = cast(dict[str, str], recipe["branches"])
        left, right, allocations["T0"] = _paired_arrays(
            detector,
            branches["left_array_value"],
            branches["right_array_value"],
        )
        padding_nodes = cast(int, recipe["parameters"]["padding_nodes"])
        values = (left, right) if builder == "exit_value_alias" else (None, None)
        return (
            _normal_exit([_late_scope(detector, left, padding_nodes)], values[0]),
            _normal_exit([_late_scope(detector, right, padding_nodes)], values[1]),
        ), allocations

    if builder == "nested_object":
        branches = cast(dict[str, str], recipe["branches"])
        left, right, allocations["T0"] = _paired_arrays(
            detector,
            branches["left_array_value"],
            branches["right_array_value"],
        )
        padding_nodes = cast(int, recipe["parameters"]["padding_nodes"])

        def nested_scope(array_binding: dict[str, Any]) -> dict[str, dict[str, Any]]:
            return {
                "direct": array_binding,
                "wrapper": _static_object(
                    detector,
                    nested=array_binding,
                    padding_nodes=padding_nodes,
                ),
            }

        return (
            _normal_exit([nested_scope(left)]),
            _normal_exit([nested_scope(right)]),
        ), allocations

    if builder == "cross_scope":
        branches = cast(dict[str, str], recipe["branches"])
        left, right, allocations["T0"] = _paired_arrays(
            detector,
            branches["left_array_value"],
            branches["right_array_value"],
        )
        padding_nodes = cast(int, recipe["parameters"]["padding_nodes"])

        def cross_env(array_binding: dict[str, Any]) -> list[dict[str, dict[str, Any]]]:
            return [
                {
                    "outer_array": array_binding,
                    "carrier": _static_object(detector, padding_nodes=padding_nodes),
                },
                {"inner_array": array_binding, "inner_alias": array_binding},
            ]

        return (_normal_exit(cross_env(left)), _normal_exit(cross_env(right))), allocations

    if builder == "distinct_allocations":
        distinct_branches = cast(dict[str, dict[str, str]], recipe["branches"])
        left_a, right_a, allocations["T0"] = _paired_arrays(
            detector,
            distinct_branches["left"]["a"],
            distinct_branches["right"]["a"],
        )
        left_b, right_b, allocations["T1"] = _paired_arrays(
            detector,
            distinct_branches["left"]["b"],
            distinct_branches["right"]["b"],
        )
        padding_nodes = cast(int, recipe["parameters"]["padding_nodes"])

        def distinct_scope(
            a: dict[str, Any],
            b: dict[str, Any],
        ) -> dict[str, dict[str, Any]]:
            return {
                "a": a,
                "a_alias": a,
                "b": b,
                "b_alias": b,
                "carrier": _static_object(detector, padding_nodes=padding_nodes),
            }

        return (
            _normal_exit([distinct_scope(left_a, left_b)]),
            _normal_exit([distinct_scope(right_a, right_b)]),
        ), allocations

    if builder == "wide_scopes":
        branches = cast(dict[str, str], recipe["branches"])
        left, right, allocations["T0"] = _paired_arrays(
            detector,
            branches["left_array_value"],
            branches["right_array_value"],
        )
        scalar_count = cast(int, recipe["parameters"]["scalar_count"])

        def wide_env(array_binding: dict[str, Any]) -> list[dict[str, dict[str, Any]]]:
            outer: dict[str, dict[str, Any]] = {
                "prefix": detector._flow_static_string("prefix"),
                "array": array_binding,
            }
            outer.update(
                {
                    f"scalar_{index}": detector._flow_static_number(index)
                    for index in range(scalar_count)
                }
            )
            outer["tail"] = detector._flow_static_string("tail")
            inner = {
                "flag": detector._flow_static_bool(True),
                "inner_alias": array_binding,
                "object": _static_object(detector),
            }
            return [outer, inner]

        return (_normal_exit(wide_env(left)), _normal_exit(wide_env(right))), allocations

    if builder == "nonarray_cycle":
        branches = cast(dict[str, str], recipe["branches"])
        left, right, allocations["T0"] = _paired_arrays(
            detector,
            branches["left_array_value"],
            branches["right_array_value"],
        )
        padding_nodes = cast(int, recipe["parameters"]["padding_nodes"])
        left_node, allocations["T_AST"] = _deep_ast_decoy(detector)
        right_node, right_ast_allocation = _deep_ast_decoy(
            detector,
            allocation=allocations["T_AST"],
        )
        if right_ast_allocation is not allocations["T_AST"]:
            raise AssertionError

        def cycle_scope(
            array_binding: dict[str, Any],
            ast_node: dict[str, Any],
        ) -> dict[str, dict[str, Any]]:
            object_binding = _static_object(
                detector,
                padding_nodes=padding_nodes,
                cycle=True,
            )
            object_state = object_binding.get("state")
            if isinstance(object_state, dict):
                object_state["node"] = ast_node
            return {
                "array": array_binding,
                "object": object_binding,
                "object_alias": object_binding,
            }

        return (
            _normal_exit([cycle_scope(left, left_node)]),
            _normal_exit([cycle_scope(right, right_node)]),
        ), allocations

    if builder == "mixed_completions":
        branches = cast(dict[str, str], recipe["normal_branches"])
        left, right, allocations["T0"] = _paired_arrays(
            detector,
            branches["left_array_value"],
            branches["right_array_value"],
        )
        padding_nodes = cast(int, recipe["parameters"]["padding_nodes"])
        exits: list[endpoints_module._FlowStatementExit] = [
            _normal_exit([_late_scope(detector, left, padding_nodes)]),
            _normal_exit([_late_scope(detector, right, padding_nodes)]),
        ]
        for abrupt_spec in cast(list[dict[str, Any]], recipe["abrupt"]):
            abrupt_array = _array(detector, cast(str, abrupt_spec["array_value"]))
            marker = detector._flow_static_string(cast(str, abrupt_spec["marker"]))
            abrupt_scope = {
                "array": abrupt_array,
                "array_alias": abrupt_array,
                "marker": marker,
            }
            exits.append(
                endpoints_module._FlowStatementExit(
                    _completion(cast(str, abrupt_spec["completion"])),
                    [abrupt_scope],
                    abrupt_array,
                )
            )
        return tuple(exits), allocations

    raise AssertionError(f"unrecognized authority builder: {builder}")


def _graph_snapshot_roots(roots: tuple[object, ...]) -> object:
    queue: list[dict[str, Any] | list[Any]] = []
    indexes: dict[int, int] = {}
    records: list[object] = []

    def reference(value: object) -> object:
        value_type = type(value)
        if value_type is str:
            return ("str", value)
        if value_type is int:
            return ("int", value)
        if value_type is bool:
            return ("bool", value)
        if value is None:
            return ("NoneType", None)
        if isinstance(value, (dict, list)):
            identity = id(value)
            existing = indexes.get(identity)
            if existing is not None:
                return ("ref", existing)
            index = len(queue)
            indexes[identity] = index
            queue.append(value)
            records.append(None)
            return ("ref", index)
        if isinstance(value, endpoints_module._FlowCompletion):
            return ("completion", value.kind, value.target)
        if value is None or isinstance(value, (bool, int, float, str)):
            return (type(value).__name__, value)
        return ("identity", type(value).__name__, id(value))

    root_references = tuple(reference(root) for root in roots)
    cursor = 0
    while cursor < len(queue):
        value = queue[cursor]
        if isinstance(value, dict):
            children = []
            for key, item in value.items():
                # The fixtures contain millions of repeated scalar fields.
                # Inline their exact descriptors without dropping any identity,
                # edge, insertion order, alias, or subclass observation.
                item_type = type(item)
                if item_type is str:
                    child = ("str", item)
                elif item_type is int:
                    child = ("int", item)
                elif item_type is bool:
                    child = ("bool", item)
                elif item is None:
                    child = ("NoneType", None)
                else:
                    child = reference(item)
                children.append((key, child))
            records[cursor] = (
                "dict",
                id(value),
                tuple(children),
            )
        else:
            records[cursor] = (
                "list",
                id(value),
                tuple([reference(item) for item in value]),
            )
        cursor += 1
    return root_references, tuple(records)


def _input_snapshot(exits: tuple[endpoints_module._FlowStatementExit, ...]) -> object:
    roots: list[object] = []
    exit_descriptors: list[object] = []
    for exit_ in exits:
        roots.extend((exit_.env, exit_.value))
        exit_descriptors.append(
            (id(exit_), exit_.completion.kind, exit_.completion.target, len(roots) - 2)
        )
    return tuple(exit_descriptors), _graph_snapshot_roots(tuple(roots))


def _reachable_container_count(env: list[dict[str, dict[str, Any]]]) -> int:
    pending: list[object] = [env]
    seen: set[int] = set()
    visited = 0
    while pending:
        value = pending.pop()
        if not isinstance(value, (dict, list)):
            continue
        identity = id(value)
        if identity in seen:
            continue
        seen.add(identity)
        visited += 1
        if isinstance(value, list):
            pending.extend(value)
            continue
        kind = value.get("kind")
        if isinstance(kind, str):
            state = value.get("state")
            if kind == "static_array":
                continue
            if isinstance(state, (dict, list)):
                pending.append(state)
            continue
        if isinstance(value.get("type"), str):
            continue
        pending.extend(item for key, item in value.items() if key != "node")
    return visited


def _ordered_children(
    value: dict[str, Any] | list[Any],
    policy: str,
    skipped_keys: frozenset[str],
) -> list[object]:
    if isinstance(value, list):
        children = list(value)
        if policy in {"reverse-insertion", "sorted-key-with-list-order-reversed"}:
            children.reverse()
        return children
    items = [(key, child) for key, child in value.items() if key not in skipped_keys]
    if policy == "reverse-insertion":
        items.reverse()
    elif policy == "sorted-key-with-list-order-reversed":
        items.sort(key=lambda item: item[0])
    return [child for _key, child in items]


def _authority_graph_profile(
    *roots: object,
    policy: str = "insertion",
    skipped_keys: frozenset[str] = frozenset(),
    charge_ast: bool = False,
) -> tuple[object, ...]:
    if policy not in {
        "insertion",
        "reverse-insertion",
        "sorted-key-with-list-order-reversed",
    }:
        raise AssertionError
    pending = list(reversed(roots))
    seen: set[int] = set()
    charged = 0
    popped = 0
    ast_roots = 0
    array_bindings = 0
    inspected_edges = 0
    allocation_states: dict[int, set[int]] = {}
    while pending:
        value = pending.pop()
        if not isinstance(value, (dict, list)):
            continue
        identity = id(value)
        if identity in seen:
            continue
        seen.add(identity)
        popped += 1
        if isinstance(value, list):
            charged += 1
            children = _ordered_children(value, policy, skipped_keys)
            inspected_edges += len(children)
            pending.extend(reversed(children))
            continue
        kind = value.get("kind")
        if isinstance(kind, str):
            charged += 1
            state = value.get("state")
            if kind == "static_array":
                array_bindings += 1
                if isinstance(state, dict):
                    allocation = state.get(EndpointDetector._FLOW_ARRAY_ALLOCATION_SLOT)
                    if allocation is not None:
                        allocation_states.setdefault(id(allocation), set()).add(id(state))
                continue
            if isinstance(state, (dict, list)):
                inspected_edges += 1
                pending.append(state)
            continue
        if isinstance(value.get("type"), str):
            ast_roots += 1
            charged += int(charge_ast)
            continue
        charged += 1
        children = _ordered_children(value, policy, skipped_keys)
        inspected_edges += len(children)
        pending.extend(reversed(children))
    allocation_profile = frozenset(
        (allocation, frozenset(states)) for allocation, states in allocation_states.items()
    )
    return (
        charged,
        popped,
        ast_roots,
        array_bindings,
        charged > 4_096,
        inspected_edges,
        frozenset(seen),
        allocation_profile,
    )


def _authority_graph_metrics(*roots: object) -> tuple[int, int, int, int]:
    profile = _authority_graph_profile(*roots)
    return cast(tuple[int, int, int, int], profile[:4])


def _all_mutable_metrics(*roots: object) -> tuple[int, int]:
    pending = list(roots)
    seen: set[int] = set()
    arrays = 0
    while pending:
        value = pending.pop()
        if not isinstance(value, (dict, list)):
            continue
        identity = id(value)
        if identity in seen:
            continue
        seen.add(identity)
        if isinstance(value, dict):
            arrays += value.get("kind") == "static_array"
            pending.extend(value.values())
        else:
            pending.extend(value)
    return len(seen), arrays


def _normalized_graph(
    roots: tuple[object, ...],
    allocations: tuple[object, ...],
) -> object:
    queue: list[dict[str, Any] | list[Any]] = []
    indexes: dict[int, int] = {}
    records: list[object] = []
    allocation_indexes = {id(allocation): index for index, allocation in enumerate(allocations)}

    def reference(value: object) -> object:
        if isinstance(value, (dict, list)):
            identity = id(value)
            existing = indexes.get(identity)
            if existing is not None:
                return ("ref", existing)
            index = len(queue)
            indexes[identity] = index
            queue.append(value)
            records.append(None)
            return ("ref", index)
        if isinstance(value, endpoints_module._FlowCompletion):
            return ("completion", value.kind, value.target)
        if value is None or isinstance(value, (bool, int, float, str)):
            return (type(value).__name__, value)
        allocation_index = allocation_indexes.get(id(value))
        if allocation_index is not None:
            return ("allocation", allocation_index)
        return ("opaque", type(value).__name__)

    root_references = tuple(reference(root) for root in roots)
    cursor = 0
    while cursor < len(queue):
        value = queue[cursor]
        if isinstance(value, dict) and value.get("kind") == "static_array":
            state = value.get("state")
            allocation = (
                state.get(EndpointDetector._FLOW_ARRAY_ALLOCATION_SLOT)
                if isinstance(state, dict)
                else None
            )
            records[cursor] = (
                "array",
                allocation_indexes.get(id(allocation), -1),
                bool(value.get("was_http")),
                bool(value.get("declared")),
            )
        elif isinstance(value, dict):
            records[cursor] = (
                "dict",
                tuple((key, reference(item)) for key, item in value.items()),
            )
        else:
            records[cursor] = ("list", tuple(reference(item) for item in value))
        cursor += 1
    return root_references, tuple(records)


def _normal_clone_separation_ok(
    originals: tuple[endpoints_module._FlowStatementExit, ...],
    projected: tuple[endpoints_module._FlowStatementExit, ...],
) -> bool:
    if len(originals) != len(projected):
        return False
    output_ids: list[set[int]] = []
    for original, output in zip(originals, projected, strict=True):
        if output is original or output.env is original.env or len(output.env) != len(original.env):
            return False
        if any(
            output_scope is original_scope
            for output_scope, original_scope in zip(output.env, original.env, strict=True)
        ):
            return False
        original_ids = _mutable_ids(original.env, original.value)
        candidate_ids = _mutable_ids(output.env, output.value)
        if original_ids & candidate_ids:
            return False
        output_ids.append(candidate_ids)
    return all(
        not left & right
        for index, left in enumerate(output_ids)
        for right in output_ids[index + 1 :]
    )


def _assert_fixture_shape(fixture: _Fixture) -> None:
    recipe = fixture.recipe
    normal_inputs = fixture.normal_inputs
    builder = cast(str, recipe["builder"])
    if builder == "mixed_completions":
        expected_count = cast(int, recipe["parameters"]["normal_reachable_containers"])
        if not all(
            _reachable_container_count(exit_.env) == expected_count for exit_ in normal_inputs
        ):
            raise AssertionError
        return

    scope_specs = cast(list[dict[str, Any]], recipe["scopes"])
    expected_count = cast(int, recipe["parameters"]["reachable_containers"])
    for exit_ in normal_inputs:
        if len(exit_.env) != len(scope_specs):
            raise AssertionError
        if _reachable_container_count(exit_.env) != expected_count:
            raise AssertionError
        for scope, scope_spec in zip(exit_.env, scope_specs, strict=True):
            if tuple(scope) != _expanded_scope_keys(scope_spec):
                raise AssertionError


def _build_fixture(recipe: dict[str, Any]) -> _Fixture:
    detector, context = _detector_context()
    exits, allocations = _build_exits(detector, recipe)
    normal_inputs = tuple(
        exit_ for exit_ in exits if exit_.completion == endpoints_module._FLOW_NORMAL
    )
    abrupt_inputs = tuple(
        exit_ for exit_ in exits if exit_.completion != endpoints_module._FLOW_NORMAL
    )
    fixture = _Fixture(
        recipe=recipe,
        detector=detector,
        context=context,
        exits=exits,
        normal_inputs=normal_inputs,
        abrupt_inputs=abrupt_inputs,
        allocations=allocations,
        input_snapshot=_input_snapshot(exits),
    )
    _assert_fixture_shape(fixture)
    return fixture


def _binding_state(binding: object) -> dict[str, Any]:
    if not isinstance(binding, dict):
        raise AssertionError
    state = binding.get("state")
    if not isinstance(state, dict):
        raise AssertionError
    return state


def _supplemental_recipe(ordinal: int) -> dict[str, Any]:
    index = ordinal - len(_LEGACY_RECIPES)
    if index < 0 or index >= len(_SUPPLEMENTAL_RECIPES):
        raise AssertionError
    return _SUPPLEMENTAL_RECIPES[index]


def _supplemental_node_scope(
    detector: EndpointDetector,
    surface: str,
    array: dict[str, Any],
    padding_nodes: int,
) -> tuple[dict[str, dict[str, Any]], tuple[dict[str, Any], ...]]:
    safe = detector._flow_static_string(cast(str, _AUTHORITY["constants"]["safe"]))
    if surface == "lexical_scope":
        carrier = detector._flow_static_object(
            cast(dict[str, Any], _AUTHORITY["carrier_fixture"]["node"]),
            evaluated_property_bindings={"safe": safe},
        )
        if padding_nodes:
            _binding_state(carrier)["padding"] = _padding(padding_nodes)
        return {"node": array, "carrier": carrier}, (array,)

    if surface == "evaluated_property_bindings":
        wrapper = detector._flow_static_object(
            cast(dict[str, Any], _AUTHORITY["carrier_fixture"]["node"]),
            evaluated_property_bindings={"node": array, "safe": safe},
        )
        if padding_nodes:
            _binding_state(wrapper)["padding"] = _padding(padding_nodes)
        return {"wrapper": wrapper}, (array,)

    if surface == "ordinary_generic_map":
        wrapper = detector._flow_static_object(
            cast(dict[str, Any], _AUTHORITY["carrier_fixture"]["node"]),
            evaluated_property_bindings={"safe": safe},
        )
        wrapper_state = _binding_state(wrapper)
        wrapper_state["generic_map"] = {"node": array}
        if padding_nodes:
            wrapper_state["padding"] = _padding(padding_nodes)
        return {"wrapper": wrapper}, (array,)

    if surface == "global_properties":
        global_state: dict[str, Any] = {"properties": {"node": array, "safe": safe}}
        if padding_nodes:
            global_state["padding"] = _padding(padding_nodes)
        global_binding = detector._flow_binding("global_object", state=global_state)
        return {detector._FLOW_BROWSER_GLOBAL_SLOT: global_binding}, (array,)

    if surface == "shared_state_bindings":
        secondary = dict(array)
        if secondary is array or secondary.get("state") is not array.get("state"):
            raise AssertionError
        wrapper = detector._flow_static_object(
            cast(dict[str, Any], _AUTHORITY["carrier_fixture"]["node"]),
            evaluated_property_bindings={"safe": safe},
        )
        wrapper_state = _binding_state(wrapper)
        wrapper_state["alias_map"] = {"node": [array, secondary]}
        if padding_nodes:
            wrapper_state["padding"] = _padding(padding_nodes)
        return {"wrapper": wrapper}, (array, secondary)

    raise AssertionError


def _supplemental_control_scope(
    detector: EndpointDetector,
    target: dict[str, Any],
    control: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    wrapper = detector._flow_static_object(
        cast(dict[str, Any], _AUTHORITY["carrier_fixture"]["node"]),
        evaluated_property_bindings={"kind": control, "type": control},
    )
    return {"kind": target, "type": target, "wrapper": wrapper}


def _supplemental_ast_boundary_scope(
    detector: EndpointDetector,
    array: dict[str, Any],
    padding_nodes: int,
) -> dict[str, dict[str, Any]]:
    safe = detector._flow_static_string(cast(str, _AUTHORITY["constants"]["safe"]))
    carrier = detector._flow_binding(
        "static_object",
        state={
            "evaluated_property_bindings": {"safe": safe},
            "ast_terminal": {"type": "OpaqueTerminal", "name": "authority"},
            "padding": _padding(padding_nodes),
        },
    )
    return {"array": array, "carrier": carrier}


def _build_supplemental_fixture(ordinal: int) -> _SupplementalFixture:
    recipe = _supplemental_recipe(ordinal)
    detector, context = _detector_context()
    mode = cast(str, recipe["mode"])
    surface = cast(str, recipe["surface"])
    branches = cast(dict[str, str], recipe["branch_values"])
    arrays: tuple[tuple[dict[str, Any], ...], ...]
    allocations: tuple[object, ...]

    if mode == "distinct_states":
        left = _array(detector, branches["left_primary_T0"])
        target_allocation = _allocation(detector, left)
        if target_allocation is _MISSING:
            raise AssertionError
        left_secondary = _array(
            detector,
            branches["left_secondary_T0"],
            allocation=target_allocation,
        )
        right = _array(
            detector,
            branches["right_primary_T0"],
            allocation=target_allocation,
        )
        right_secondary = _array(
            detector,
            branches["right_secondary_T0"],
            allocation=target_allocation,
        )
        left_scope = {"primary": left, "secondary": left_secondary}
        right_scope = {"primary": right, "secondary": right_secondary}
        arrays = ((left, left_secondary), (right, right_secondary))
        allocations = (target_allocation,)
    elif mode == "ast_boundary":
        left, right, target_allocation = _paired_arrays(
            detector,
            branches["left_T0"],
            branches["right_T0"],
        )
        padding_nodes = cast(int, recipe["graph"]["padding_containers"])
        left_scope = _supplemental_ast_boundary_scope(
            detector,
            left,
            padding_nodes,
        )
        right_scope = _supplemental_ast_boundary_scope(
            detector,
            right,
            padding_nodes,
        )
        arrays = ((left,), (right,))
        allocations = (target_allocation,)
    else:
        if ordinal == 11:
            left = _rich_array(
                detector,
                (
                    branches["left_T0"],
                    branches["left_T0_index1"],
                    branches["left_T0_named"],
                ),
            )
            target_allocation = _allocation(detector, left)
            if target_allocation is _MISSING:
                raise AssertionError
            right = _rich_array(
                detector,
                (
                    branches["right_T0"],
                    branches["right_T0_index1"],
                    branches["right_T0_named"],
                ),
                allocation=target_allocation,
            )
        else:
            left, right, target_allocation = _paired_arrays(
                detector,
                branches["left_T0"],
                branches["right_T0"],
            )

    if mode == "control":
        control_value = branches["shared_T1"]
        left_control = _array(detector, control_value)
        control_allocation = _allocation(detector, left_control)
        right_control = _array(detector, control_value, allocation=control_allocation)
        left_scope = _supplemental_control_scope(detector, left, left_control)
        right_scope = _supplemental_control_scope(detector, right, right_control)
        arrays = ((left, left_control), (right, right_control))
        allocations = (target_allocation, control_allocation)
    elif mode not in {"distinct_states", "ast_boundary"}:
        padding_nodes = cast(int, recipe["graph"]["padding_containers"])
        left_scope, left_arrays = _supplemental_node_scope(
            detector,
            surface,
            left,
            padding_nodes,
        )
        right_scope, right_arrays = _supplemental_node_scope(
            detector,
            surface,
            right,
            padding_nodes,
        )
        arrays = (left_arrays, right_arrays)
        allocations = (target_allocation,)

    exits = (_normal_exit([left_scope]), _normal_exit([right_scope]))
    return _SupplementalFixture(
        ordinal=ordinal,
        detector=detector,
        context=context,
        exits=exits,
        arrays=arrays,
        allocations=allocations,
        input_snapshot=_input_snapshot(exits),
    )


def _resolve_exit_path(exit_: endpoints_module._FlowStatementExit, path: str) -> object:
    current: object = exit_
    for component in path.split("."):
        if component == "exit":
            continue
        if isinstance(current, endpoints_module._FlowStatementExit):
            if component == "value":
                current = current.value
                continue
            if component.startswith("s") and component[1:].isdigit():
                scope_index = int(component[1:])
                if scope_index >= len(current.env):
                    return _MISSING
                current = current.env[scope_index]
                continue
            return _MISSING
        index: int | None = None
        if component.endswith("]") and "[" in component:
            component, _, raw_index = component[:-1].rpartition("[")
            if not raw_index.isdigit():
                return _MISSING
            index = int(raw_index)
        if isinstance(current, list):
            if component or index is None or index >= len(current):
                return _MISSING
            current = current[index]
            continue
        if not isinstance(current, dict):
            return _MISSING
        key = (
            EndpointDetector._FLOW_BROWSER_GLOBAL_SLOT
            if component == "$BROWSER_GLOBAL"
            else component
        )
        if key in current:
            current = current[key]
        else:
            state = current.get("state")
            properties = (
                state.get("evaluated_property_bindings") if isinstance(state, dict) else None
            )
            if not isinstance(properties, dict) or key not in properties:
                return _MISSING
            current = properties[key]
        if index is not None:
            if not isinstance(current, list) or index >= len(current):
                return _MISSING
            current = current[index]
    return current


def _resolve_prefixed_path(
    normal_exits: tuple[endpoints_module._FlowStatementExit, ...],
    path: str,
) -> object:
    branch, separator, remainder = path.partition(".")
    if separator and branch in {"left", "right"}:
        index = 0 if branch == "left" else 1
        if index >= len(normal_exits):
            return _MISSING
        return _resolve_exit_path(normal_exits[index], remainder)
    return _MISSING


def _path_leaves(
    detector: EndpointDetector,
    binding: dict[str, Any],
) -> tuple[dict[str, Any], ...]:
    leaves: list[dict[str, Any]] = []
    pending = [binding]
    seen: set[int] = set()
    while pending:
        candidate = pending.pop()
        identity = id(candidate)
        if identity in seen:
            return ()
        seen.add(identity)
        if candidate.get("kind") == "path_union":
            alternatives = detector._flow_path_alternatives(candidate)
            if not alternatives:
                return ()
            pending.extend(reversed(alternatives))
        else:
            leaves.append(candidate)
    return tuple(leaves)


def _blocked_observation(
    detector: EndpointDetector,
    exit_: endpoints_module._FlowStatementExit,
    binding: object,
    *,
    index: int | None = None,
) -> list[object]:
    if not isinstance(binding, dict):
        return [False]
    cloned_graph = endpoints_module._clone_flow_graph({"env": exit_.env, "binding": binding})
    cloned_env = cloned_graph.get("env")
    cloned_binding = cloned_graph.get("binding")
    if (
        not isinstance(cloned_env, list)
        or not all(
            isinstance(scope, dict)
            and all(
                isinstance(name, str) and isinstance(value, dict) for name, value in scope.items()
            )
            for scope in cloned_env
        )
        or not isinstance(cloned_binding, dict)
    ):
        return [False]
    read, _receiver = detector._flow_eval_array_index_read_result(
        cloned_binding,
        (cast(int, _AUTHORITY["blocked_observation"]["probe_index"]) if index is None else index),
        cast(list[dict[str, dict[str, Any]]], cloned_env),
        {},
        depth=0,
    )
    member = cast(dict[str, Any], _AUTHORITY["blocked_observation"]["probe_member"])
    details = detector._flow_url_details(member, read.binding)
    leaves = _path_leaves(detector, read.binding)
    leaves_blocked = bool(leaves) and all(
        leaf.get("block_flat_resolution") is True
        and detector._flow_static_value(leaf) is None
        and not detector._flow_binding_is_definitely_nullish(leaf)
        and not detector._flow_binding_is_definitely_nonnullish(leaf)
        and detector._flow_binding_truthiness(leaf) is None
        for leaf in leaves
    )
    return [
        sorted(read.outcomes),
        detector._flow_static_value(read.binding),
        read.binding.get("block_flat_resolution") is True,
        detector._flow_binding_is_definitely_nullish(read.binding),
        detector._flow_binding_is_definitely_nonnullish(read.binding),
        detector._flow_binding_truthiness(read.binding),
        detector._flow_blocks_flat_expr(member, read.binding),
        details.get("url"),
        details.get("url_confidence"),
        details.get("notes"),
        leaves_blocked,
    ]


def _named_observation(
    detector: EndpointDetector,
    exit_: endpoints_module._FlowStatementExit,
    binding: object,
    member_name: str,
) -> list[object]:
    if not isinstance(binding, dict):
        return [False]
    cloned_graph = endpoints_module._clone_flow_graph({"env": exit_.env, "binding": binding})
    cloned_env = cloned_graph.get("env")
    cloned_binding = cloned_graph.get("binding")
    if not isinstance(cloned_env, list) or not isinstance(cloned_binding, dict):
        return [False]
    member = {
        "type": "MemberExpression",
        "computed": False,
        "object": {"type": "Identifier", "name": "subject"},
        "property": {"type": "Identifier", "name": member_name},
    }
    deferred = detector._flow_member_binding(
        member,
        cloned_binding,
        cast(list[dict[str, dict[str, Any]]], cloned_env),
        {},
        depth=0,
        captured_name=member_name,
    )
    read = detector._flow_eval_member_read_result(
        deferred,
        cast(list[dict[str, dict[str, Any]]], cloned_env),
        {},
        depth=0,
    )
    details = detector._flow_url_details(member, read.binding)
    return [
        sorted(read.outcomes),
        detector._flow_static_value(read.binding),
        read.binding.get("kind"),
        detector._flow_binding_is_definitely_nullish(read.binding),
        detector._flow_binding_is_definitely_nonnullish(read.binding),
        detector._flow_binding_truthiness(read.binding),
        detector._flow_blocks_flat_expr(member, read.binding),
        details.get("url"),
        details.get("url_confidence"),
        details.get("notes"),
    ]


def _padding_signature(value: object) -> tuple[int, bool]:
    if not isinstance(value, dict):
        return 0, False
    current = value
    seen: set[int] = set()
    count = 0
    while True:
        identity = id(current)
        if identity in seen:
            return count, False
        seen.add(identity)
        count += 1
        if not current:
            return count, True
        if tuple(current) != ("next",):
            return count, False
        child = current.get("next")
        if not isinstance(child, dict):
            return count, False
        current = child


def _object_semantics_ok(
    detector: EndpointDetector,
    original: dict[str, Any],
    projected: object,
) -> bool:
    if not isinstance(projected, dict) or projected.get("kind") != "static_object":
        return False
    original_state = original.get("state")
    projected_state = projected.get("state")
    if not isinstance(original_state, dict) or not isinstance(projected_state, dict):
        return False
    if tuple(projected_state) != tuple(original_state):
        return False
    if projected_state.get("node") != original_state.get("node"):
        return False
    original_properties = original_state.get("evaluated_property_bindings")
    projected_properties = projected_state.get("evaluated_property_bindings")
    if not isinstance(original_properties, dict) or not isinstance(projected_properties, dict):
        return False
    if tuple(projected_properties) != tuple(original_properties):
        return False
    for name, original_property in original_properties.items():
        projected_property = projected_properties.get(name)
        if not isinstance(projected_property, dict):
            return False
        if original_property.get("kind") == "static_array":
            if projected_property.get("kind") != "static_array":
                return False
        elif not detector._flow_states_equal(projected_property, original_property):
            return False
    if "padding" in original_state:
        original_padding = _padding_signature(original_state.get("padding"))
        projected_padding = _padding_signature(projected_state.get("padding"))
        if not original_padding[1] or projected_padding != original_padding:
            return False
    if "cycle" in original_state and projected_state.get("cycle") is not projected_state:
        return False
    return True


def _normal_scope_shape_ok(
    recipe: dict[str, Any],
    normal_exits: tuple[endpoints_module._FlowStatementExit, ...],
) -> bool:
    if "normal_scope_shape" not in recipe["profiles"]:
        return True
    scope_specs = cast(list[dict[str, Any]], recipe["scopes"])
    for exit_ in normal_exits:
        if len(exit_.env) != len(scope_specs):
            return False
        for scope, scope_spec in zip(exit_.env, scope_specs, strict=True):
            if tuple(scope) != _expanded_scope_keys(scope_spec):
                return False
            if len(scope) != scope_spec["cardinality"]:
                return False
    return True


def _normal_nonarray_ok(
    fixture: _Fixture,
    normal_exits: tuple[endpoints_module._FlowStatementExit, ...],
) -> bool:
    profiles = cast(list[str], fixture.recipe["profiles"])
    if "normal_nonarray_semantics" not in profiles:
        return True
    if len(normal_exits) != len(fixture.normal_inputs):
        return False
    require_direct_equality = "every_direct_nonarray_binding_flow_states_equal" in profiles
    for original_exit, projected_exit in zip(
        fixture.normal_inputs,
        normal_exits,
        strict=True,
    ):
        if len(projected_exit.env) != len(original_exit.env):
            return False
        for original_scope, projected_scope in zip(
            original_exit.env,
            projected_exit.env,
            strict=True,
        ):
            for name, original_binding in original_scope.items():
                if original_binding.get("kind") == "static_array":
                    continue
                projected_binding = projected_scope.get(name)
                if original_binding.get("kind") == "static_object":
                    if not _object_semantics_ok(
                        fixture.detector,
                        original_binding,
                        projected_binding,
                    ):
                        return False
                elif not isinstance(
                    projected_binding, dict
                ) or not fixture.detector._flow_states_equal(
                    projected_binding,
                    original_binding,
                ):
                    return False
                if require_direct_equality and (
                    not isinstance(projected_binding, dict)
                    or not fixture.detector._flow_states_equal(
                        projected_binding,
                        original_binding,
                    )
                ):
                    return False
    return True


def _arrays_ok(
    fixture: _Fixture,
    normal_exits: tuple[endpoints_module._FlowStatementExit, ...],
) -> bool:
    if "blocked_array_observation" not in fixture.recipe["profiles"]:
        return True
    expected = cast(list[object], _AUTHORITY["blocked_observation"]["expected"])
    for allocation_spec in cast(list[dict[str, Any]], fixture.recipe["allocations"]):
        for path in cast(list[str], allocation_spec["input_paths"]):
            branch = path.split(".", 1)[0]
            index = 0 if branch == "left" else 1
            if index >= len(normal_exits):
                return False
            binding = _resolve_prefixed_path(normal_exits, path)
            if _blocked_observation(fixture.detector, normal_exits[index], binding) != expected:
                return False
    return True


def _same_relations_ok(
    fixture: _Fixture,
    normal_exits: tuple[endpoints_module._FlowStatementExit, ...],
) -> bool:
    for relation in cast(list[dict[str, Any]], fixture.recipe["identity"]):
        kind = cast(str, relation["kind"])
        paths = cast(list[str], relation["paths"])
        if kind == "same-object" or kind in {"distinct-allocation-token", "distinct-state"}:
            continue
        if kind == "output-distinct-state-between-exits":
            values = [_resolve_prefixed_path(normal_exits, path) for path in paths]
            if _MISSING in values or len({id(value) for value in values}) != len(values):
                return False
            continue
        if any(path.startswith(("left.", "right.")) for path in paths):
            groups = [[_resolve_prefixed_path(normal_exits, path) for path in paths]]
        else:
            groups = [[_resolve_exit_path(exit_, path) for path in paths] for exit_ in normal_exits]
        for values in groups:
            if _MISSING in values:
                return False
            if kind == "same-binding" or kind == "output-same-binding-per-exit":
                if any(value is not values[0] for value in values[1:]):
                    return False
            elif kind == "same-state":
                states = [
                    value.get("state") if isinstance(value, dict) else _MISSING for value in values
                ]
                if _MISSING in states or any(state is not states[0] for state in states[1:]):
                    return False
            elif kind == "self-cycle":
                if len(values) != 2 or values[0] is not values[1]:
                    return False
            else:
                return False
    return True


def _distinct_relations_ok(
    fixture: _Fixture,
    normal_exits: tuple[endpoints_module._FlowStatementExit, ...],
) -> bool:
    for relation in cast(list[dict[str, Any]], fixture.recipe["identity"]):
        kind = cast(str, relation["kind"])
        paths = cast(list[str], relation["paths"])
        if kind == "distinct-allocation-token":
            tokens = [fixture.allocations.get(path, _MISSING) for path in paths]
            if _MISSING in tokens or len({id(token) for token in tokens}) != len(tokens):
                return False
        elif kind == "distinct-state":
            for exit_ in normal_exits:
                values = [_resolve_exit_path(exit_, path) for path in paths]
                if _MISSING in values or len({id(value) for value in values}) != len(values):
                    return False
    return True


def _allocation_tokens_ok(
    fixture: _Fixture,
    normal_exits: tuple[endpoints_module._FlowStatementExit, ...],
) -> bool:
    for allocation_spec in cast(list[dict[str, Any]], fixture.recipe.get("allocations", [])):
        token_name = cast(str, allocation_spec["token"])
        expected_token = fixture.allocations.get(token_name, _MISSING)
        if expected_token is _MISSING:
            return False
        for path in cast(list[str], allocation_spec["input_paths"]):
            binding = _resolve_prefixed_path(normal_exits, path)
            if _allocation(fixture.detector, binding) is not expected_token:
                return False
    return True


def _mutable_ids(*roots: object) -> set[int]:
    pending = list(roots)
    seen: set[int] = set()
    while pending:
        value = pending.pop()
        if not isinstance(value, (dict, list)):
            continue
        identity = id(value)
        if identity in seen:
            continue
        seen.add(identity)
        pending.extend(value.values() if isinstance(value, dict) else value)
    return seen


def _iter_bindings(*roots: object) -> tuple[dict[str, Any], ...]:
    pending = list(roots)
    seen: set[int] = set()
    bindings: list[dict[str, Any]] = []
    while pending:
        value = pending.pop()
        if not isinstance(value, (dict, list)) or id(value) in seen:
            continue
        seen.add(id(value))
        if isinstance(value, dict):
            if isinstance(value.get("kind"), str):
                bindings.append(value)
            pending.extend(value.values())
        else:
            pending.extend(value)
    return tuple(bindings)


def _clone_separation_ok(
    fixture: _Fixture,
    normal_exits: tuple[endpoints_module._FlowStatementExit, ...],
) -> bool:
    if "normal_clone_separation" not in fixture.recipe["profiles"]:
        return True
    if len(normal_exits) != len(fixture.normal_inputs):
        return False
    projected_id_sets: list[set[int]] = []
    for original, projected in zip(fixture.normal_inputs, normal_exits, strict=True):
        if projected is original or projected.env is original.env:
            return False
        if len(projected.env) != len(original.env):
            return False
        if any(
            projected_scope is original_scope
            for projected_scope, original_scope in zip(
                projected.env,
                original.env,
                strict=True,
            )
        ):
            return False
        original_ids = _mutable_ids(original.env, original.value)
        projected_ids = _mutable_ids(projected.env, projected.value)
        if original_ids & projected_ids:
            return False
        projected_id_sets.append(projected_ids)
    return all(
        not left & right
        for index, left in enumerate(projected_id_sets)
        for right in projected_id_sets[index + 1 :]
    )


def _expected_scope_keys(recipe: dict[str, Any]) -> tuple[str, ...]:
    raw = (
        recipe.get("scope_key_order")
        if recipe.get("mode") == "control"
        else cast(dict[str, Any], recipe["state_and_key_order"])["scope"]
    )
    return tuple(
        EndpointDetector._FLOW_BROWSER_GLOBAL_SLOT if key == "$BROWSER_GLOBAL" else key
        for key in cast(list[str], raw)
    )


def _rich_array_shape_ok(
    fixture: _SupplementalFixture,
    binding: dict[str, Any],
    expected_values: tuple[str, str, str],
) -> bool:
    surface = cast(dict[str, Any], _supplemental_recipe(fixture.ordinal)["rich_array_surface"])
    state = binding.get("state")
    if not isinstance(state, dict):
        return False
    expected_state_order = tuple(
        fixture.detector._FLOW_ARRAY_ALLOCATION_SLOT
        if key == "<FLOW_ARRAY_ALLOCATION_SLOT>"
        else key
        for key in cast(list[str], surface["state_key_order"])
    )
    entries = state.get("indexed_entries")
    properties = state.get("properties")
    if not isinstance(entries, dict) or not isinstance(properties, dict):
        return False
    if (
        tuple(state) != expected_state_order
        or state.get("logical_length") != surface["logical_length"]
        or tuple(entries) != tuple(cast(list[int], surface["indexed_entry_order"]))
    ):
        return False
    if tuple(properties) != tuple(cast(list[str], surface["property_order"])):
        return False
    descriptors = [entries.get(0), entries.get(1), properties.get(surface["named_property"])]
    for descriptor, expected_value in zip(descriptors, expected_values, strict=True):
        if (
            not isinstance(descriptor, dict)
            or tuple(descriptor) != tuple(cast(list[str], surface["descriptor_key_order"]))
            or descriptor.get("writable") is not True
            or descriptor.get("configurable") is not True
            or descriptor.get("enumerable") is not True
        ):
            return False
        value = descriptor.get("value")
        if (
            not isinstance(value, dict)
            or fixture.detector._flow_static_value(value) != expected_value
        ):
            return False
    return (
        state.get("length_writable") is True
        and state.get("extensible") is True
        and state.get("indexed_unknown") is False
        and state.get("uncertain") is False
        and state.get(fixture.detector._FLOW_ARRAY_ALLOCATION_SLOT) is fixture.allocations[0]
    )


def _supplemental_shape_ok(
    fixture: _SupplementalFixture,
    recipe: dict[str, Any],
) -> bool:
    graph = cast(dict[str, Any], recipe["graph"])
    expected_metrics = (
        cast(int, graph["charged_flow_containers"]),
        cast(int, graph["popped_mutable_containers"]),
        cast(int, graph["ast_terminal_roots"]),
        cast(int, graph["array_binding_containers"]),
    )
    policies = cast(
        list[str],
        _SUPPLEMENTAL_AUTHORITY["order_independence_contract"]["neighbor_policies"],
    )
    for exit_ in fixture.exits:
        profiles = tuple(_authority_graph_profile(exit_.env, policy=policy) for policy in policies)
        if any(profile != profiles[0] for profile in profiles[1:]):
            return False
        if profiles[0][:4] != expected_metrics:
            return False
    if any(tuple(exit_.env[0]) != _expected_scope_keys(recipe) for exit_ in fixture.exits):
        return False

    surface = cast(str, recipe["surface"])
    padding_nodes = cast(int, graph["padding_containers"])
    for branch, exit_ in enumerate(fixture.exits):
        scope = exit_.env[0]
        arrays = fixture.arrays[branch]
        branch_values = cast(dict[str, str], recipe["branch_values"])
        if len(arrays) != cast(int, graph["array_binding_containers"]):
            return False
        expected_values: tuple[str, ...]
        if surface == "distinct_state_same_allocation":
            expected_values = (
                (
                    branch_values["left_primary_T0"],
                    branch_values["left_secondary_T0"],
                )
                if branch == 0
                else (
                    branch_values["right_primary_T0"],
                    branch_values["right_secondary_T0"],
                )
            )
        elif surface == "kind_type_control":
            expected_values = (
                branch_values["left_T0"] if branch == 0 else branch_values["right_T0"],
                branch_values["shared_T1"],
            )
        elif surface == "shared_state_bindings":
            expected_values = (
                branch_values["left_T0"] if branch == 0 else branch_values["right_T0"],
            ) * len(arrays)
        else:
            expected_values = (
                branch_values["left_T0"] if branch == 0 else branch_values["right_T0"],
            )
        if (
            tuple(_exact_array_zero_value(fixture.detector, array) for array in arrays)
            != expected_values
        ):
            return False
        if any(
            _allocation(fixture.detector, array) is not fixture.allocations[0]
            for array in arrays
            if surface != "kind_type_control" or array is arrays[0]
        ):
            return False

        if surface == "distinct_state_same_allocation":
            states = tuple(array.get("state") for array in arrays)
            if (
                len(arrays) != 2
                or arrays[0] is arrays[1]
                or not all(isinstance(state, dict) for state in states)
                or states[0] is states[1]
                or not fixture.detector._flow_states_equal(arrays[0], arrays[1])
            ):
                return False
            continue

        state: dict[str, Any] | None = None
        property_map: dict[str, Any] | None = None
        if surface == "lexical_scope":
            if scope.get("node") is not arrays[0]:
                return False
            state = _binding_state(scope.get("carrier"))
            property_map = cast(dict[str, Any], state.get("evaluated_property_bindings"))
        elif surface in {
            "evaluated_property_bindings",
            "ordinary_generic_map",
            "shared_state_bindings",
        }:
            state = _binding_state(scope.get("wrapper"))
            property_map = cast(dict[str, Any], state.get("evaluated_property_bindings"))
            if (
                surface == "evaluated_property_bindings"
                and property_map.get("node") is not arrays[0]
            ):
                return False
            if surface == "ordinary_generic_map":
                generic_map = state.get("generic_map")
                if not isinstance(generic_map, dict) or generic_map.get("node") is not arrays[0]:
                    return False
            if surface == "shared_state_bindings":
                alias_map = state.get("alias_map")
                node_list = alias_map.get("node") if isinstance(alias_map, dict) else None
                if (
                    not isinstance(node_list, list)
                    or tuple(node_list) != arrays
                    or arrays[0] is arrays[1]
                    or arrays[0].get("state") is not arrays[1].get("state")
                ):
                    return False
        elif surface == "global_properties":
            global_binding = scope.get(fixture.detector._FLOW_BROWSER_GLOBAL_SLOT)
            if (
                not isinstance(global_binding, dict)
                or global_binding.get("kind") != "global_object"
            ):
                return False
            state = _binding_state(global_binding)
            property_map = cast(dict[str, Any], state.get("properties"))
            if property_map.get("node") is not arrays[0]:
                return False
        elif surface == "kind_type_control":
            if (
                scope.get("kind") is not arrays[0]
                or scope.get("type") is not arrays[0]
                or _allocation(fixture.detector, arrays[1]) is not fixture.allocations[1]
                or fixture.allocations[0] is fixture.allocations[1]
                or _exact_array_zero_value(fixture.detector, arrays[1])
                != branch_values["shared_T1"]
            ):
                return False
            state = _binding_state(scope.get("wrapper"))
            property_map = cast(dict[str, Any], state.get("evaluated_property_bindings"))
            if (
                property_map.get("kind") is not arrays[1]
                or property_map.get("type") is not arrays[1]
            ):
                return False
        elif surface == "ast_budget_boundary":
            if scope.get("array") is not arrays[0]:
                return False
            state = _binding_state(scope.get("carrier"))
            property_map = cast(dict[str, Any], state.get("evaluated_property_bindings"))
            terminal = state.get("ast_terminal")
            if (
                not isinstance(terminal, dict)
                or tuple(terminal)
                != tuple(cast(list[str], recipe["state_and_key_order"]["ast_terminal"]))
                or not isinstance(terminal.get("type"), str)
            ):
                return False
        else:
            return False

        if not isinstance(state, dict) or not isinstance(property_map, dict):
            return False
        if (
            surface not in {"global_properties", "ast_budget_boundary"}
            and state.get("node") != _AUTHORITY["carrier_fixture"]["node"]
        ):
            return False
        if surface != "kind_type_control":
            safe = property_map.get("safe")
            if not isinstance(safe, dict) or fixture.detector._flow_static_value(safe) != cast(
                str, _AUTHORITY["constants"]["safe"]
            ):
                return False
        order_spec = cast(dict[str, Any], recipe.get("state_and_key_order", recipe.get("wrapper")))
        raw_state_order = order_spec.get(
            "carrier",
            order_spec.get(
                "wrapper",
                order_spec.get("global_state", order_spec.get("state_key_order")),
            ),
        )
        if raw_state_order is not None:
            expected_state_order = tuple(
                key for key in cast(list[str], raw_state_order) if key != "padding" or padding_nodes
            )
            if tuple(state) != expected_state_order:
                return False
        property_order = order_spec.get(
            "evaluated_property_bindings",
            order_spec.get(
                "properties",
                order_spec.get("evaluated_property_bindings_key_order"),
            ),
        )
        if property_order is not None and tuple(property_map) != tuple(
            cast(list[str], property_order)
        ):
            return False
        if surface == "ordinary_generic_map":
            generic_map = state.get("generic_map")
            if not isinstance(generic_map, dict) or tuple(generic_map) != tuple(
                cast(list[str], order_spec["generic_map"])
            ):
                return False
        if surface == "shared_state_bindings":
            alias_map = state.get("alias_map")
            if not isinstance(alias_map, dict) or tuple(alias_map) != tuple(
                cast(list[str], order_spec["alias_map"])
            ):
                return False
        if padding_nodes and _padding_signature(state.get("padding")) != (padding_nodes, True):
            return False
        if fixture.ordinal == 11:
            rich_values = (
                (
                    branch_values["left_T0"],
                    branch_values["left_T0_index1"],
                    branch_values["left_T0_named"],
                )
                if branch == 0
                else (
                    branch_values["right_T0"],
                    branch_values["right_T0_index1"],
                    branch_values["right_T0_named"],
                )
            )
            if not _rich_array_shape_ok(fixture, arrays[0], rich_values):
                return False
    if fixture.ordinal == 20:
        graph = cast(dict[str, Any], recipe["graph"])
        expected_skip = cast(int, graph["incoming-name-skip-containers"])
        if expected_skip != 5 or not isinstance(graph.get("incoming-name-skip-formula"), str):
            return False
        for exit_ in fixture.exits:
            skipped = _authority_graph_profile(
                exit_.env,
                skipped_keys=frozenset({"kind", "type"}),
            )
            if skipped[0] != expected_skip:
                return False
    return _input_snapshot(fixture.exits) == fixture.input_snapshot


def _allocation_index_ok(
    fixture: _SupplementalFixture,
    expected_counts: tuple[int, ...],
) -> bool:
    for branch, exit_ in enumerate(fixture.exits):
        index = fixture.detector._flow_array_states_by_allocation(exit_.env)
        if not isinstance(index, dict) or len(index) != len(fixture.allocations):
            return False
        index_by_allocation = cast(dict[object, list[dict[str, Any]]], index)
        for allocation, expected_count in zip(
            fixture.allocations,
            expected_counts,
            strict=True,
        ):
            states = index_by_allocation.get(allocation)
            if not isinstance(states, list) or len(states) != expected_count:
                return False
            expected_states = {id(array.get("state")) for array in fixture.arrays[branch]}
            if len({id(state) for state in states}) != expected_count:
                return False
            if any(id(state) not in expected_states for state in states):
                return False
    return _input_snapshot(fixture.exits) == fixture.input_snapshot


def _projected_array_bindings(
    recipe: dict[str, Any],
    projected: tuple[endpoints_module._FlowStatementExit, ...],
) -> tuple[tuple[dict[str, Any], ...], ...] | None:
    raw_paths = recipe.get("array_paths_per_exit")
    if not isinstance(raw_paths, list) or not all(isinstance(path, str) for path in raw_paths):
        return None
    branches: list[tuple[dict[str, Any], ...]] = []
    for exit_ in projected:
        values = tuple(_resolve_exit_path(exit_, path) for path in raw_paths)
        if not all(isinstance(value, dict) for value in values):
            return None
        branches.append(cast(tuple[dict[str, Any], ...], values))
    return tuple(branches)


def _blocked_state_exact(
    fixture: _SupplementalFixture,
    binding: dict[str, Any],
) -> bool:
    contract = cast(dict[str, Any], _SUPPLEMENTAL_AUTHORITY["blocked_state_contract"])
    state = binding.get("state")
    if not isinstance(state, dict):
        return False
    expected_binding_order = tuple(cast(list[str], contract["binding_key_order"]))
    expected_state_order = tuple(
        fixture.detector._FLOW_ARRAY_ALLOCATION_SLOT
        if key == "<FLOW_ARRAY_ALLOCATION_SLOT>"
        else key
        for key in cast(list[str], contract["state_key_order"])
    )
    fields = cast(dict[str, object], contract["binding_fields"])
    if tuple(binding) != expected_binding_order or any(
        binding.get(name) != expected for name, expected in fields.items()
    ):
        return False
    if tuple(state) != expected_state_order:
        return False
    for name, expected in cast(dict[str, object], contract["state_fields"]).items():
        if state.get(name) != expected:
            return False
    authority = state.get("dropped_indexed_authority")
    if not isinstance(authority, dict) or tuple(authority) != tuple(
        cast(list[str], contract["dropped_indexed_authority_key_order"])
    ):
        return False
    if authority != contract["dropped_indexed_authority_fields"]:
        return False
    return state.get(fixture.detector._FLOW_ARRAY_ALLOCATION_SLOT) is fixture.allocations[0]


def _blocked_bindings_ok(
    fixture: _SupplementalFixture,
    recipe: dict[str, Any],
    projected: tuple[endpoints_module._FlowStatementExit, ...],
    bindings: tuple[tuple[dict[str, Any], ...], ...],
) -> bool:
    expected = cast(list[object], _AUTHORITY["blocked_observation"]["expected"])
    before = _input_snapshot(projected)
    for exit_, branch in zip(projected, bindings, strict=True):
        for binding in branch:
            if _blocked_observation(fixture.detector, exit_, binding) != expected:
                return False
            if fixture.ordinal == 11:
                contract = cast(
                    dict[str, Any],
                    _SUPPLEMENTAL_AUTHORITY["blocked_state_contract"],
                )
                indexed_expected = cast(list[object], contract["indexed_probe_expected"])
                if any(
                    _blocked_observation(
                        fixture.detector,
                        exit_,
                        binding,
                        index=ordinal,
                    )
                    != indexed_expected
                    for ordinal in cast(list[int], contract["indexed_probe_ordinals"])
                ):
                    return False
                named = cast(dict[str, Any], contract["named_probe"])
                if _named_observation(
                    fixture.detector,
                    exit_,
                    binding,
                    cast(str, named["member"]),
                ) != cast(list[object], named["expected"]):
                    return False
                if not _blocked_state_exact(fixture, binding):
                    return False
                forbidden = set(cast(dict[str, str], recipe["branch_values"]).values())
                if any(
                    fixture.detector._flow_static_value(value) in forbidden
                    for value in _iter_bindings(binding)
                ):
                    return False
    return _input_snapshot(projected) == before


def _supplemental_projection_ok(
    fixture: _SupplementalFixture,
    recipe: dict[str, Any],
    projected: tuple[endpoints_module._FlowStatementExit, ...],
) -> bool:
    if not _normal_clone_separation_ok(fixture.exits, projected):
        return False
    for original, output in zip(fixture.exits, projected, strict=True):
        before = _normalized_graph((original.env, original.value), fixture.allocations)
        after = _normalized_graph((output.env, output.value), fixture.allocations)
        if before != after:
            return False
    bindings = _projected_array_bindings(recipe, projected)
    if bindings is None or not _blocked_bindings_ok(fixture, recipe, projected, bindings):
        return False
    for branch in bindings:
        if len(branch) != cast(int, recipe["expected"]["array_binding_count_per_exit"]):
            return False
        if any(
            _allocation(fixture.detector, binding) is not fixture.allocations[0]
            for binding in branch
        ):
            return False
        if cast(str, recipe["surface"]) == "shared_state_bindings" and (
            branch[0] is branch[1] or branch[0].get("state") is not branch[1].get("state")
        ):
            return False
    return _input_snapshot(fixture.exits) == fixture.input_snapshot


def _supplemental_control_ok(
    fixture: _SupplementalFixture,
    projected: tuple[endpoints_module._FlowStatementExit, ...],
) -> bool:
    if not _normal_clone_separation_ok(fixture.exits, projected):
        return False
    expected_blocked = cast(list[object], _AUTHORITY["blocked_observation"]["expected"])
    control_value = cast(
        str,
        _supplemental_recipe(fixture.ordinal)["branch_values"]["shared_T1"],
    )
    before = _input_snapshot(projected)
    for original, output in zip(fixture.exits, projected, strict=True):
        if _normalized_graph((original.env,), fixture.allocations) != _normalized_graph(
            (output.env,), fixture.allocations
        ):
            return False
        scope = output.env[0]
        target = scope.get("kind")
        wrapper_state = _binding_state(scope.get("wrapper"))
        properties = wrapper_state.get("evaluated_property_bindings")
        control = properties.get("kind") if isinstance(properties, dict) else None
        if (
            target is not scope.get("type")
            or not isinstance(target, dict)
            or _blocked_observation(fixture.detector, output, target) != expected_blocked
            or not isinstance(properties, dict)
            or control is not properties.get("type")
            or _exact_array_zero_value(fixture.detector, control) != control_value
            or _allocation(fixture.detector, target) is not fixture.allocations[0]
            or _allocation(fixture.detector, control) is not fixture.allocations[1]
        ):
            return False
    return (
        _input_snapshot(projected) == before
        and _input_snapshot(fixture.exits) == fixture.input_snapshot
    )


def _joined_array_state_exact(
    fixture: _SupplementalFixture,
    binding: dict[str, Any],
) -> bool:
    contract = cast(dict[str, Any], _SUPPLEMENTAL_AUTHORITY["joined_state_contract"])
    state = binding.get("state")
    if not isinstance(state, dict):
        return False
    fields = cast(dict[str, object], contract["binding_fields"])
    if any(binding.get(name) != expected for name, expected in fields.items()):
        return False
    expected_state_order = tuple(
        fixture.detector._FLOW_ARRAY_ALLOCATION_SLOT
        if key == "<FLOW_ARRAY_ALLOCATION_SLOT>"
        else key
        for key in cast(list[str], contract["state_key_order"])
    )
    if tuple(state) != expected_state_order:
        return False
    state_fields = cast(dict[str, object], contract["state_fields"])
    if (
        state.get("logical_length") != state_fields["logical_length"]
        or state.get("properties") != state_fields["properties"]
        or state.get("length_writable") is not state_fields["length_writable"]
        or state.get("extensible") is not state_fields["extensible"]
        or state.get("indexed_unknown") is not state_fields["indexed_unknown"]
        or state.get("uncertain") is not state_fields["uncertain"]
        or state.get(fixture.detector._FLOW_ARRAY_ALLOCATION_SLOT) is not fixture.allocations[0]
    ):
        return False
    entries = state.get("indexed_entries")
    if not isinstance(entries, dict) or tuple(entries) != tuple(
        cast(list[int], state_fields["indexed_entry_order"])
    ):
        return False
    entry = entries.get(0)
    entry_contract = cast(dict[str, Any], contract["entry_0"])
    if not isinstance(entry, dict) or tuple(entry) != tuple(
        cast(list[str], entry_contract["descriptor_key_order"])
    ):
        return False
    descriptor = cast(dict[str, object], entry_contract["descriptor"])
    if any(entry.get(name) is not expected for name, expected in descriptor.items()):
        return False
    value = entry.get("value")
    expected_value = cast(dict[str, object], entry_contract["value"])
    return (
        isinstance(value, dict)
        and set(value) == set(expected_value)
        and all(value.get(name) == expected for name, expected in expected_value.items())
    )


def _joined_projection_ok(
    fixture: _SupplementalFixture,
    recipe: dict[str, Any],
    projected: tuple[endpoints_module._FlowStatementExit, ...],
) -> bool:
    if not _normal_clone_separation_ok(fixture.exits, projected):
        return False
    bindings = _projected_array_bindings(recipe, projected)
    expected_count = cast(int, recipe["expected"]["array_binding_count_per_exit"])
    if bindings is None or any(len(branch) != expected_count for branch in bindings):
        return False
    for original, output, branch in zip(
        fixture.exits,
        projected,
        bindings,
        strict=True,
    ):
        if _normalized_graph((original.env,), fixture.allocations) != _normalized_graph(
            (output.env,), fixture.allocations
        ):
            return False
        states = tuple(binding.get("state") for binding in branch)
        if (
            any(
                _allocation(fixture.detector, binding) is not fixture.allocations[0]
                or not _joined_array_state_exact(fixture, binding)
                for binding in branch
            )
            or len({id(binding) for binding in branch}) != len(branch)
            or len({id(state) for state in states}) != len(states)
            or any(
                not fixture.detector._flow_states_equal(branch[0], binding)
                for binding in branch[1:]
            )
        ):
            return False
    return _input_snapshot(fixture.exits) == fixture.input_snapshot and _event_contract_ok(
        fixture.context,
        cast(int, recipe["expected"]["event_count"]),
    )


def _event_contract_ok(context: AnalysisContext, expected_count: int) -> bool:
    events = _events(context)
    if events is None or len(events) != expected_count:
        return False
    contract = cast(dict[str, Any], _SUPPLEMENTAL_AUTHORITY["event_contract"])
    if expected_count == 0:
        return _digest(events) == cast(str, contract["empty_event_canonical_sha256"])
    if events != (contract["event"],):
        return False
    canonical = _canonical_bytes(events[0])
    return len(canonical) <= cast(
        int, contract["max_canonical_utf8_bytes_per_case"]
    ) and hashlib.sha256(canonical).hexdigest().upper() == cast(
        str, contract["event_canonical_sha256"]
    )


def _completion_label(completion: endpoints_module._FlowCompletion) -> str:
    return (
        completion.kind if completion.target is None else f"{completion.kind}:{completion.target}"
    )


def _exact_array_zero_value(detector: EndpointDetector, binding: object) -> object:
    if not isinstance(binding, dict) or binding.get("kind") != "static_array":
        return _MISSING
    state = binding.get("state")
    entries = state.get("indexed_entries") if isinstance(state, dict) else None
    entry = entries.get(0) if isinstance(entries, dict) else None
    value = entry.get("value") if isinstance(entry, dict) else None
    return detector._flow_static_value(value) if isinstance(value, dict) else _MISSING


def _abrupt_identity_ok(
    fixture: _Fixture,
    projected: tuple[endpoints_module._FlowStatementExit, ...],
) -> bool:
    if "abrupt_exit_identity_and_exact_authority" not in fixture.recipe["profiles"]:
        return True
    expected_order = cast(list[str], fixture.recipe["parameters"]["projected_exit_order"])
    normal_index = 0
    actual_order: list[str] = []
    for exit_ in projected:
        if exit_.completion == endpoints_module._FLOW_NORMAL:
            actual_order.append("normal-left" if normal_index == 0 else "normal-right")
            normal_index += 1
        else:
            actual_order.append(_completion_label(exit_.completion))
    if actual_order != expected_order:
        return False
    projected_abrupt = tuple(
        exit_ for exit_ in projected if exit_.completion != endpoints_module._FLOW_NORMAL
    )
    abrupt_specs = cast(list[dict[str, Any]], fixture.recipe["abrupt"])
    if len(projected_abrupt) != len(fixture.abrupt_inputs) or len(projected_abrupt) != len(
        abrupt_specs
    ):
        return False
    for original, output, specification in zip(
        fixture.abrupt_inputs,
        projected_abrupt,
        abrupt_specs,
        strict=True,
    ):
        if (
            output is not original
            or output.env is not original.env
            or output.value is not original.value
        ):
            return False
        if tuple(output.env[0]) != tuple(cast(list[str], specification["scope_keys"])):
            return False
        array = output.env[0].get("array")
        if array is not output.env[0].get("array_alias") or array is not output.value:
            return False
        if _exact_array_zero_value(fixture.detector, array) != specification["array_value"]:
            return False
        marker = output.env[0].get("marker")
        if not isinstance(marker, dict):
            return False
        if fixture.detector._flow_static_value(marker) != specification["marker"]:
            return False
    return True


def _events(context: AnalysisContext) -> tuple[dict[str, object], ...] | None:
    raw_events = context.metadata.get("analysis_incomplete", [])
    if not isinstance(raw_events, list) or not all(isinstance(event, dict) for event in raw_events):
        return None
    events: list[dict[str, object]] = []
    for raw_event in raw_events:
        event = dict(raw_event)
        # The sealed event contract predates the additive completeness key: a provenance
        # abstention must carry it, and the sealed fields are compared without it.
        if event.get("phase") == "http_provenance" and event.pop("coverage_preserved", None) is not True:
            return None
        events.append(event)
    return tuple(events)


def _expected_summary(recipe: dict[str, Any]) -> dict[str, object]:
    fields = cast(list[str], _AUTHORITY["summary_schema"]["ordered_fields"])
    expected: dict[str, object] = {}
    for field in fields:
        if field == "id":
            expected[field] = recipe["id"]
        elif field == "event_count":
            expected[field] = _AUTHORITY["summary_schema"]["event_count_by_case"][recipe["id"]]
        else:
            expected[field] = True
    return expected


def _deep_ast_binding(root: object) -> object:
    if not isinstance(root, dict) or tuple(root) != ("type", "sourceType", "body"):
        return _MISSING
    if root.get("type") != "Program" or root.get("sourceType") != "script":
        return _MISSING
    body = root.get("body")
    if not isinstance(body, list) or len(body) != 1:
        return _MISSING
    statement = body[0]
    if not isinstance(statement, dict) or tuple(statement) != ("type", "expression"):
        return _MISSING
    if statement.get("type") != "ExpressionStatement":
        return _MISSING
    current = statement.get("expression")
    for ordinal in range(64):
        if (
            not isinstance(current, dict)
            or tuple(current) != ("type", "operator", "prefix", "argument", "x_gt_ordinal")
            or current.get("type") != "UnaryExpression"
            or current.get("operator") != "void"
            or current.get("prefix") is not True
            or current.get("x_gt_ordinal") != ordinal
        ):
            return _MISSING
        current = current.get("argument")
    return current


def _deep_ast_projection_ok(
    fixture: _Fixture,
    projected: tuple[endpoints_module._FlowStatementExit, ...],
) -> bool:
    allocation = fixture.allocations.get("T_AST", _MISSING)
    if allocation is _MISSING or len(projected) < 2:
        return False
    specification = cast(dict[str, Any], _SUPPLEMENTAL_AUTHORITY["deep_ast_patch"])
    assertions = cast(dict[str, Any], specification["assertions"])
    for original, output in zip(fixture.normal_inputs, projected[:2], strict=True):
        if _authority_graph_metrics(original.env) != (
            cast(int, assertions["charged_flow_containers"]),
            cast(int, assertions["popped_mutable_containers"]),
            cast(int, assertions["ast_terminal_roots"]),
            cast(int, assertions["real_reachable_array_bindings"]),
        ):
            return False
        if _all_mutable_metrics(original.env) != (
            cast(int, assertions["all_mutable_containers_if_illegally_descended"]),
            cast(int, assertions["array_bindings_if_illegally_descended"]),
        ):
            return False
        original_object = original.env[0].get("object")
        output_object = output.env[0].get("object")
        original_decoy = _deep_ast_binding(_binding_state(original_object).get("node"))
        output_decoy = _deep_ast_binding(_binding_state(output_object).get("node"))
        if (
            _allocation(fixture.detector, original_decoy) is not allocation
            or _allocation(fixture.detector, output_decoy) is not allocation
            or _exact_array_zero_value(fixture.detector, original_decoy)
            != assertions["decoy_value_after_projection"]
            or _exact_array_zero_value(fixture.detector, output_decoy)
            != assertions["decoy_value_after_projection"]
        ):
            return False
        output_state = output_decoy.get("state") if isinstance(output_decoy, dict) else None
        if not isinstance(output_state, dict) or output_state.get("indexed_unknown") is not False:
            return False
    return True


def _evaluate_case(recipe: dict[str, Any]) -> dict[str, object]:
    fixture = _build_fixture(recipe)
    projected = fixture.detector._flow_meet_static_arrays(fixture.exits)
    input_immutable = _input_snapshot(fixture.exits) == fixture.input_snapshot
    normal_exits = tuple(
        exit_ for exit_ in projected if exit_.completion == endpoints_module._FLOW_NORMAL
    )
    scope_shape_ok = _normal_scope_shape_ok(recipe, normal_exits)
    nonarray_ok = _normal_nonarray_ok(fixture, normal_exits)
    if "T_AST" in fixture.allocations:
        nonarray_ok = nonarray_ok and _deep_ast_projection_ok(fixture, normal_exits)
    projected_before_arrays = _input_snapshot(projected)
    arrays_ok = _arrays_ok(fixture, normal_exits)
    projected_after_arrays = _input_snapshot(projected)
    arrays_ok = arrays_ok and projected_after_arrays == projected_before_arrays
    summary_values: dict[str, object] = {
        "id": recipe["id"],
        "scope_shape_ok": scope_shape_ok,
        "nonarray_ok": nonarray_ok,
        "arrays_ok": arrays_ok,
        "same_relations_ok": _same_relations_ok(fixture, normal_exits),
        "distinct_relations_ok": _distinct_relations_ok(fixture, normal_exits),
        "allocation_tokens_ok": _allocation_tokens_ok(fixture, normal_exits),
        "clone_separation_ok": _clone_separation_ok(fixture, normal_exits),
        "input_immutable": input_immutable,
        "abrupt_identity_ok": _abrupt_identity_ok(fixture, projected),
        "event_count": (len(events) if (events := _events(fixture.context)) is not None else -1),
    }
    fields = cast(list[str], _AUTHORITY["summary_schema"]["ordered_fields"])
    return {field: summary_values.get(field, False) for field in fields}


def _evaluate_supplemental(ordinal: int) -> tuple[bool, int]:
    fixture = _build_supplemental_fixture(ordinal)
    recipe = _supplemental_recipe(ordinal)
    shape_ok = _supplemental_shape_ok(fixture, recipe)
    mode = cast(str, recipe["mode"])
    expected_event_count = cast(int, recipe["expected"]["event_count"])
    if mode == "under":
        operation_ok = _allocation_index_ok(fixture, (1,))
    elif mode == "overflow":
        discovery_overflowed = all(
            fixture.detector._flow_array_states_by_allocation(exit_.env) is None
            for exit_ in fixture.exits
        )
        projected = fixture.detector._flow_meet_static_arrays(fixture.exits)
        operation_ok = discovery_overflowed and _supplemental_projection_ok(
            fixture,
            recipe,
            projected,
        )
    elif mode == "control":
        index_ok = _allocation_index_ok(fixture, (1, 1))
        projected = fixture.detector._flow_meet_static_arrays(fixture.exits)
        operation_ok = index_ok and _supplemental_control_ok(fixture, projected)
    elif mode == "distinct_states":
        index_ok = _allocation_index_ok(fixture, (2,))
        projected = fixture.detector._flow_meet_static_arrays(fixture.exits)
        operation_ok = index_ok and _joined_projection_ok(fixture, recipe, projected)
    elif mode == "ast_boundary":
        index_ok = _allocation_index_ok(fixture, (1,))
        projected = fixture.detector._flow_meet_static_arrays(fixture.exits)
        operation_ok = index_ok and _joined_projection_ok(fixture, recipe, projected)
    else:
        return False, -1
    event_ok = _event_contract_ok(fixture.context, expected_event_count)
    return shape_ok and operation_ok and event_ok, expected_event_count


def _semantic_observation(ordinal: int) -> tuple[bool, int]:
    try:
        if ordinal < len(_LEGACY_RECIPES):
            recipe = _LEGACY_RECIPES[ordinal]
            summary = _evaluate_case(recipe)
            event = summary.get("event_count")
            return summary == _expected_summary(recipe), event if isinstance(event, int) else -1
        return _evaluate_supplemental(ordinal)
    except Exception:
        return False, -1


def _worker_semantic_observation(ordinal: int) -> tuple[bool, int]:
    try:
        return _semantic_observation(ordinal)
    except BaseException:
        return False, -1


def _digest(value: object) -> str:
    return hashlib.sha256(_canonical_bytes(value)).hexdigest().upper()


def _digest_text(value: str) -> str:
    return hashlib.sha256(value.encode("ascii")).hexdigest().upper()


def _is_digest(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789ABCDEF" for character in value)
    )


def _partition_record_ok(record: dict[str, Any]) -> bool:
    semantic = record.get("semantic_outcomes")
    nodes = record.get("node_outcomes")
    if (
        not isinstance(semantic, list)
        or len(semantic) != 23
        or not all(isinstance(value, bool) for value in semantic)
        or not isinstance(nodes, list)
        or len(nodes) != 28
        or not all(isinstance(value, bool) for value in nodes)
    ):
        return False
    meta_fields = (
        "identity_outcome",
        "event_outcome",
        "repeat_outcome",
        "exception_outcome",
        "worker_outcome",
    )
    if any(not isinstance(record.get(field), bool) for field in meta_fields):
        return False
    expected_nodes = [
        record["identity_outcome"],
        *semantic,
        record["event_outcome"],
        record["repeat_outcome"],
        record["exception_outcome"],
        record["worker_outcome"],
    ]
    return (
        nodes == expected_nodes
        and record.get("total") == 28
        and record.get("pass") == sum(nodes)
        and record.get("fail") == 28 - sum(nodes)
        and record.get("semantic_pass") == sum(semantic)
        and record.get("semantic_fail") == 23 - sum(semantic)
        and record.get("semantic_outcome_sha256") == _digest(semantic)
        and record.get("node_outcome_sha256") == _digest(nodes)
    )


def _reference_array_index(
    env: list[dict[str, dict[str, Any]]],
    *,
    skipped_keys: frozenset[str] = frozenset(),
    charge_ast: bool = False,
    deduplicate_states: bool = True,
    collapse_distinct_states: bool = False,
    neighbor_policy: str = "insertion",
) -> dict[object, list[dict[str, Any]]] | None:
    allocations: dict[object, list[dict[str, Any]]] = {}
    pending: list[object] = [env]
    seen: set[int] = set()
    charged = 0
    while pending:
        value = pending.pop()
        if not isinstance(value, (dict, list)):
            continue
        identity = id(value)
        if identity in seen:
            continue
        seen.add(identity)
        is_ast = (
            isinstance(value, dict)
            and isinstance(value.get("type"), str)
            and not isinstance(value.get("kind"), str)
        )
        if is_ast and not charge_ast:
            continue
        charged += 1
        if charged > 4_096:
            return None
        if isinstance(value, list):
            pending.extend(reversed(_ordered_children(value, neighbor_policy, skipped_keys)))
            continue
        kind = value.get("kind")
        if isinstance(kind, str):
            state = value.get("state")
            if kind == "static_array" and isinstance(state, dict):
                allocation = state.get(EndpointDetector._FLOW_ARRAY_ALLOCATION_SLOT)
                if allocation is not None:
                    states = allocations.setdefault(allocation, [])
                    if not deduplicate_states or (
                        all(existing is not state for existing in states)
                        and (not collapse_distinct_states or not states)
                    ):
                        states.append(state)
                continue
            if isinstance(state, (dict, list)):
                pending.append(state)
            continue
        if is_ast:
            continue
        pending.extend(reversed(_ordered_children(value, neighbor_policy, skipped_keys)))
    return allocations


def _reference_fail_closed(
    detector: EndpointDetector,
    exits: tuple[endpoints_module._FlowStatementExit, ...],
    *,
    skipped_keys: frozenset[str] = frozenset(),
    descend_ast: bool = False,
    separate_shared_states: bool = False,
    neighbor_policy: str = "insertion",
) -> tuple[endpoints_module._FlowStatementExit, ...]:
    projected: list[endpoints_module._FlowStatementExit] = []
    for exit_ in exits:
        if exit_.completion != endpoints_module._FLOW_NORMAL:
            projected.append(exit_)
            continue
        cloned = endpoints_module._clone_flow_graph({"env": exit_.env, "value": exit_.value})
        projected_env = cast(list[dict[str, dict[str, Any]]], cloned["env"])
        cloned_value = cloned["value"]
        projected_value = cloned_value if isinstance(cloned_value, dict) else None
        pending: list[object] = [cloned]
        seen: set[int] = set()
        arrays: list[dict[str, Any]] = []
        while pending:
            value = pending.pop()
            if not isinstance(value, (dict, list)):
                continue
            identity = id(value)
            if identity in seen:
                continue
            seen.add(identity)
            if isinstance(value, list):
                pending.extend(reversed(_ordered_children(value, neighbor_policy, skipped_keys)))
                continue
            kind = value.get("kind")
            if isinstance(kind, str):
                if kind == "static_array":
                    arrays.append(value)
                    continue
                state = value.get("state")
                if isinstance(state, (dict, list)):
                    pending.append(state)
                continue
            if isinstance(value.get("type"), str) and not descend_ast:
                continue
            pending.extend(reversed(_ordered_children(value, neighbor_policy, skipped_keys)))
        for binding in arrays:
            existing_state = binding.get("state")
            blocked = detector._flow_fail_closed_array_binding(binding)
            blocked_state = blocked.get("state")
            if (
                not separate_shared_states
                and isinstance(existing_state, dict)
                and isinstance(blocked_state, dict)
            ):
                existing_state.clear()
                existing_state.update(blocked_state)
                blocked["state"] = existing_state
            binding.clear()
            binding.update(blocked)
        projected.append(
            endpoints_module._FlowStatementExit(
                exit_.completion,
                projected_env,
                projected_value,
            )
        )
    return tuple(projected)


def _reference_meet_static_arrays(
    fixture: _SupplementalFixture,
    *,
    neighbor_policy: str = "insertion",
) -> tuple[endpoints_module._FlowStatementExit, ...]:
    allocation_maps = [
        _reference_array_index(exit_.env, neighbor_policy=neighbor_policy)
        for exit_ in fixture.exits
    ]
    if any(not isinstance(index, dict) for index in allocation_maps):
        return _reference_fail_closed(
            fixture.detector,
            fixture.exits,
            neighbor_policy=neighbor_policy,
        )
    indexes = cast(list[dict[object, list[dict[str, Any]]]], allocation_maps)
    common = set(indexes[0])
    for index in indexes[1:]:
        common.intersection_update(index)
    joined: dict[object, dict[str, Any]] = {}
    for allocation in common:
        states = [state for index in indexes for state in index[allocation]]
        if all(fixture.detector._flow_states_equal(states[0], state) for state in states[1:]):
            continue
        candidate = cast(dict[str, Any], endpoints_module._clone_flow_graph(states[0]))
        for state in states[1:]:
            merged = fixture.detector._flow_join_state("static_array", candidate, state)
            if not isinstance(merged, dict):
                raise AssertionError
            candidate = merged
        joined[allocation] = candidate

    projected: list[endpoints_module._FlowStatementExit] = []
    for exit_ in fixture.exits:
        cloned = endpoints_module._clone_flow_graph({"env": exit_.env, "value": exit_.value})
        env = cast(list[dict[str, dict[str, Any]]], cloned["env"])
        value = cloned.get("value")
        projected_index = _reference_array_index(env, neighbor_policy=neighbor_policy)
        if not isinstance(projected_index, dict):
            raise AssertionError
        for allocation, joined_state in joined.items():
            for state in projected_index.get(allocation, ()):
                state.clear()
                state.update(endpoints_module._clone_flow_graph(joined_state))
        projected.append(
            endpoints_module._FlowStatementExit(
                exit_.completion,
                env,
                value if isinstance(value, dict) else None,
            )
        )
    return tuple(projected)


def _reference_index_matches(
    fixture: _SupplementalFixture,
    counts: tuple[int, ...],
    *,
    skipped_keys: frozenset[str] = frozenset(),
    deduplicate_states: bool = True,
    collapse_distinct_states: bool = False,
    charge_ast: bool = False,
    neighbor_policy: str = "insertion",
) -> bool:
    for branch, exit_ in enumerate(fixture.exits):
        index = _reference_array_index(
            exit_.env,
            skipped_keys=skipped_keys,
            deduplicate_states=deduplicate_states,
            collapse_distinct_states=collapse_distinct_states,
            charge_ast=charge_ast,
            neighbor_policy=neighbor_policy,
        )
        if not isinstance(index, dict) or len(index) != len(fixture.allocations):
            return False
        for allocation, expected_count in zip(fixture.allocations, counts, strict=True):
            states = index.get(allocation)
            expected_states = {id(array.get("state")) for array in fixture.arrays[branch]}
            if (
                not isinstance(states, list)
                or len(states) != expected_count
                or len({id(state) for state in states}) != expected_count
                or any(id(state) not in expected_states for state in states)
            ):
                return False
    return True


def _reorder_mapping(mapping: dict[object, object]) -> None:
    items = list(mapping.items())
    mapping.clear()
    mapping.update(reversed(items))


def _residual_mutation_rejected(subcase: str) -> bool:
    fixture = _build_supplemental_fixture(11)
    recipe = _supplemental_recipe(11)
    projected = _reference_fail_closed(fixture.detector, fixture.exits)
    branches = _projected_array_bindings(recipe, projected)
    if branches is None:
        return False
    binding = branches[0][0]
    state = _binding_state(binding)
    authority = state.get("dropped_indexed_authority")
    if not isinstance(authority, dict):
        return False
    exact = fixture.detector._flow_static_string(cast(str, recipe["branch_values"]["left_T0"]))
    entry = fixture.detector._flow_array_entry(exact)
    if subcase == "retain-index-1-entry":
        state["indexed_entries"] = {1: entry}
    elif subcase == "retain-named-endpoint-property":
        state["properties"] = {"endpoint": entry}
    elif subcase == "binding-key-order":
        _reorder_mapping(cast(dict[object, object], binding))
    elif subcase == "binding-kind":
        binding["kind"] = "unknown"
    elif subcase == "binding-was-http":
        binding["was_http"] = True
    elif subcase == "binding-declared":
        binding["declared"] = True
    elif subcase == "state-key-order":
        _reorder_mapping(cast(dict[object, object], state))
    elif subcase == "state-node":
        state["node"] = {"type": "ArrayExpression"}
    elif subcase == "state-logical-length":
        state["logical_length"] = 2
    elif subcase == "state-indexed-entries":
        state["indexed_entries"] = {0: entry}
    elif subcase == "state-properties":
        state["properties"] = {"endpoint": entry}
    elif subcase == "state-length-writable":
        state["length_writable"] = True
    elif subcase == "state-extensible":
        state["extensible"] = True
    elif subcase == "state-indexed-unknown":
        state["indexed_unknown"] = False
    elif subcase == "state-uncertain":
        state["uncertain"] = False
    elif subcase == "state-allocation-identity":
        state[fixture.detector._FLOW_ARRAY_ALLOCATION_SLOT] = object()
    elif subcase == "dropped-authority-key-order":
        _reorder_mapping(cast(dict[object, object], authority))
    elif subcase == "dropped-minimum-present":
        authority["minimum_present"] = 1
    elif subcase == "dropped-maximum-present":
        authority["maximum_present"] = 0
    elif subcase == "dropped-maximum-nonconfigurable":
        authority["maximum_nonconfigurable"] = 0
    elif subcase == "dropped-configurability-unknown":
        authority["configurability_unknown"] = False
    elif subcase == "dropped-maximum-nonwritable":
        authority["maximum_nonwritable"] = 0
    elif subcase == "dropped-writability-unknown":
        authority["writability_unknown"] = False
    elif subcase == "dropped-opaque-presence":
        authority["opaque_presence"] = False
    else:
        return False
    return not _supplemental_projection_ok(fixture, recipe, projected)


def _ordinal20_formula_contract_ok() -> bool:
    recipe = _supplemental_recipe(20)
    graph = cast(dict[str, Any], recipe["graph"])
    expected_formula = (
        "1(env)+1(scope)+1(wrapper_binding)+1(wrapper_state)+1(property_map); "
        "both lexical kind/type edges and both property-map kind/type edges are skipped"
    )
    fixture = _build_supplemental_fixture(20)
    observed = tuple(
        _authority_graph_profile(
            exit_.env,
            skipped_keys=frozenset({"kind", "type"}),
        )[0]
        for exit_ in fixture.exits
    )
    subcases = cast(
        list[str],
        _SUPPLEMENTAL_AUTHORITY["mutation_subcases"]["ordinal20_skip_formula_tamper_or_ignore"],
    )
    return (
        observed == (5, 5)
        and graph.get("incoming-name-skip-containers") == 5
        and graph.get("incoming-name-skip-formula") == expected_formula
        and subcases
        == [
            "stored-5-replaced-by-7",
            "independent-skip-counter-disabled",
            "formula-field-not-read",
        ]
        and observed != (7, 7)
    )


def _run_mutation_attack(name: str) -> list[int]:
    failures: list[int] = []
    if name == "unconditional_incoming_key_node_skip":
        for ordinal in range(10, 20):
            node_fixture = _build_supplemental_fixture(ordinal)
            recipe = _supplemental_recipe(ordinal)
            if recipe["mode"] == "under":
                passed = _reference_index_matches(
                    node_fixture,
                    (1,),
                    skipped_keys=frozenset({"node"}),
                )
            else:
                projected = _reference_fail_closed(
                    node_fixture.detector,
                    node_fixture.exits,
                    skipped_keys=frozenset({"node"}),
                )
                passed = _supplemental_projection_ok(node_fixture, recipe, projected)
            if not passed:
                failures.append(ordinal)
        return failures
    if name == "descend_through_ast_provenance":
        ast_fixture = _build_fixture(_LEGACY_RECIPES[8])
        projected = _reference_fail_closed(
            ast_fixture.detector,
            ast_fixture.exits,
            descend_ast=True,
        )
        normal = tuple(
            exit_ for exit_ in projected if exit_.completion == endpoints_module._FLOW_NORMAL
        )
        if not _deep_ast_projection_ok(ast_fixture, normal):
            failures.append(8)
        return failures
    if name == "unconditional_incoming_key_kind_type_skip":
        fixture = _build_supplemental_fixture(20)
        if not _reference_index_matches(
            fixture,
            (1, 1),
            skipped_keys=frozenset({"kind", "type"}),
        ):
            failures.append(20)
        return failures
    if name == "allocation_index_keeps_duplicate_shared_state":
        fixture = _build_supplemental_fixture(18)
        if not _reference_index_matches(fixture, (1,), deduplicate_states=False):
            failures.append(18)
        return failures
    if name == "sanitation_replaces_distinct_bindings_with_distinct_states":
        fixture = _build_supplemental_fixture(19)
        recipe = _supplemental_recipe(19)
        projected = _reference_fail_closed(
            fixture.detector,
            fixture.exits,
            separate_shared_states=True,
        )
        if not _supplemental_projection_ok(fixture, recipe, projected):
            failures.append(19)
        return failures
    if name == "allocation_index_overcollapses_distinct_states":
        fixture = _build_supplemental_fixture(21)
        if not _reference_index_matches(
            fixture,
            (2,),
            collapse_distinct_states=True,
        ):
            failures.append(21)
        return failures
    if name == "ast_terminal_is_charged_to_budget":
        fixture = _build_supplemental_fixture(22)
        if not _reference_index_matches(fixture, (1,), charge_ast=True):
            failures.append(22)
        return failures
    if name == "residual_exact_array_authority_after_fail_close":
        subcases = cast(
            list[str],
            _SUPPLEMENTAL_AUTHORITY["mutation_subcases"][
                "residual_exact_array_authority_after_fail_close"
            ],
        )
        if len(subcases) != 24 or not all(
            _residual_mutation_rejected(subcase) for subcase in subcases
        ):
            return failures
        failures.append(11)
        return failures
    if name == "ordinal20_skip_formula_tamper_or_ignore":
        return failures if _ordinal20_formula_contract_ok() else [20]
    if name == "semantic_body_swallows_baseexception":
        return failures
    return failures


def _reference_controls_ok() -> bool:
    policies = cast(
        list[str],
        _SUPPLEMENTAL_AUTHORITY["order_independence_contract"]["neighbor_policies"],
    )
    for policy in policies:
        for ordinal in range(10, 20):
            fixture = _build_supplemental_fixture(ordinal)
            recipe = _supplemental_recipe(ordinal)
            if recipe["mode"] == "under":
                if not _reference_index_matches(
                    fixture,
                    (1,),
                    neighbor_policy=policy,
                ):
                    return False
            else:
                if any(
                    _reference_array_index(
                        exit_.env,
                        neighbor_policy=policy,
                    )
                    is not None
                    for exit_ in fixture.exits
                ):
                    return False
                projected = _reference_fail_closed(
                    fixture.detector,
                    fixture.exits,
                    neighbor_policy=policy,
                )
                if not _supplemental_projection_ok(fixture, recipe, projected):
                    return False
        control = _build_supplemental_fixture(20)
        if not _reference_index_matches(
            control,
            (1, 1),
            neighbor_policy=policy,
        ) or not _supplemental_control_ok(
            control,
            _reference_meet_static_arrays(control, neighbor_policy=policy),
        ):
            return False
        distinct = _build_supplemental_fixture(21)
        if not _reference_index_matches(
            distinct,
            (2,),
            neighbor_policy=policy,
        ) or not _joined_projection_ok(
            distinct,
            _supplemental_recipe(21),
            _reference_meet_static_arrays(distinct, neighbor_policy=policy),
        ):
            return False
        ast_boundary = _build_supplemental_fixture(22)
        if not _reference_index_matches(
            ast_boundary,
            (1,),
            neighbor_policy=policy,
        ) or not _joined_projection_ok(
            ast_boundary,
            _supplemental_recipe(22),
            _reference_meet_static_arrays(ast_boundary, neighbor_policy=policy),
        ):
            return False
    ast_fixture = _build_fixture(_LEGACY_RECIPES[8])
    ast_projected = _reference_fail_closed(ast_fixture.detector, ast_fixture.exits)
    ast_normal = tuple(
        exit_ for exit_ in ast_projected if exit_.completion == endpoints_module._FLOW_NORMAL
    )
    return _deep_ast_projection_ok(ast_fixture, ast_normal)


def _mutation_contract_ok() -> bool:
    mutations = cast(list[dict[str, Any]], _SUPPLEMENTAL_AUTHORITY["mutation_expectations"])
    derived_failures = {
        "unconditional_incoming_key_node_skip": list(range(10, 20)),
        "descend_through_ast_provenance": [8],
        "unconditional_incoming_key_kind_type_skip": [20],
        "allocation_index_keeps_duplicate_shared_state": [18],
        "sanitation_replaces_distinct_bindings_with_distinct_states": [19],
        "allocation_index_overcollapses_distinct_states": [21],
        "ast_terminal_is_charged_to_budget": [22],
        "residual_exact_array_authority_after_fail_close": [11],
        "ordinal20_skip_formula_tamper_or_ignore": [],
        "semantic_body_swallows_baseexception": [],
    }
    if len(mutations) != len(derived_failures) or not _reference_controls_ok():
        return False
    for mutation in mutations:
        name = mutation.get("name")
        failures = mutation.get("failed_semantic_ordinals")
        if (
            not isinstance(name, str)
            or not isinstance(failures, list)
            or not all(isinstance(ordinal, int) for ordinal in failures)
            or failures != derived_failures.get(name)
            or _run_mutation_attack(name) != failures
        ):
            return False
        semantic = [ordinal not in failures for ordinal in range(23)]
        partition = cast(dict[str, Any], mutation["partition"])
        if partition.get("semantic_outcomes") != semantic or not _partition_record_ok(partition):
            return False
    return True


def _identity_contract_ok() -> bool:
    try:
        supplement = _SUPPLEMENTAL_AUTHORITY
        base = cast(dict[str, Any], supplement["base_authority"])
        compressed = _SUPPLEMENTAL_AUTHORITY_B85.encode("ascii")
        if not (
            len(_AUTHORITY_BYTES) == base["canonical_bytes"] == 23_244
            and hashlib.sha256(_AUTHORITY_BYTES).hexdigest().upper() == base["canonical_sha256"]
            and _canonical_bytes(_AUTHORITY) == _AUTHORITY_BYTES
            and len(_SUPPLEMENTAL_AUTHORITY_BYTES) == 56_493
            and hashlib.sha256(_SUPPLEMENTAL_AUTHORITY_BYTES).hexdigest().upper()
            == "465492AECED4EF8E96C30F287D31B5C71567D4501C2C435095B722B50154C9BE"
            and _canonical_bytes(supplement) == _SUPPLEMENTAL_AUTHORITY_BYTES
            # The blob is stock zlib's level-9 stream. zlib-ng (CPython 3.14's Windows builds)
            # encodes the same bytes differently; the blob's length and hash stay pinned below and
            # it decodes to the pinned canonical bytes above.
            and (
                _ZLIB_NG
                or base64.b85encode(zlib.compress(_SUPPLEMENTAL_AUTHORITY_BYTES, 9)) == compressed
            )
            and len(compressed) == 15_325
            and hashlib.sha256(compressed).hexdigest().upper()
            == "4A20D70CA92CA02FAD03FB9C1AC5DFFDC55E708AA2262720CB6FBA706973132B"
        ):
            return False
        expected_schema = {
            "base_authority",
            "blocked_state_contract",
            "builder_contract",
            "canonicalization",
            "cases",
            "deep_ast_patch",
            "event_contract",
            "exception_contract",
            "immutable_source_states",
            "joined_state_contract",
            "mutation_expectations",
            "mutation_subcases",
            "node_contract",
            "oracle_contract",
            "order_independence_contract",
            "privacy_contract",
            "target_file",
            "test_edit_scope",
            "verification_contract",
            "version",
            "worker_contract",
        }
        if set(supplement) != expected_schema or supplement.get("version") != 3:
            return False
        legacy_bytes = _canonical_bytes(_AUTHORITY["legacy_recipe_preimage"])
        if not (
            len(legacy_bytes) == 1_177
            and hashlib.sha256(legacy_bytes).hexdigest().upper()
            == _AUTHORITY["legacy_recipe_sha256"]
            and len(_LEGACY_RECIPES) == 10
            and len(_SUPPLEMENTAL_RECIPES) == 13
            and len(_RECIPES) == 23
        ):
            return False

        cases = cast(dict[str, Any], supplement["cases"])
        internal_ids = tuple(cast(list[str], cases["all_internal_ids"]))
        if (
            tuple(cast(str, recipe["id"]) for recipe in _RECIPES) != internal_ids
            or tuple(cast(int, recipe["ordinal"]) for recipe in _SUPPLEMENTAL_RECIPES)
            != tuple(range(10, 23))
            or tuple(cast(list[str], cases["opaque_pytest_ids"]))
            != tuple(f"case-{ordinal:02d}" for ordinal in range(23))
        ):
            return False
        if any(
            _digest(recipe["expected"]) != recipe["expected_sha256"]
            for recipe in _SUPPLEMENTAL_RECIPES
        ):
            return False
        semantic_rows = cast(list[list[object]], cases["semantic_expected_rows"])
        if len(semantic_rows) != 23 or _digest(semantic_rows) != cases["semantic_expected_sha256"]:
            return False

        event = cast(dict[str, Any], supplement["event_contract"])
        event_rows = cast(list[list[int]], event["vector_rows"])
        if not (
            _digest(event["event"]) == event["event_canonical_sha256"]
            and _digest([]) == event["empty_event_canonical_sha256"]
            and _digest(event_rows) == event["vector_sha256"]
            and [row[1] for row in event_rows] == cast(list[int], cases["event_counts"])
        ):
            return False

        repeat = [*semantic_rows, *semantic_rows, *reversed(semantic_rows)]
        repeat_contract = cast(dict[str, Any], supplement["oracle_contract"])["repeat"]
        if (
            len(repeat) != repeat_contract["execution_rows"]
            or _digest(repeat) != repeat_contract["sha256"]
        ):
            return False

        worker = cast(dict[str, Any], supplement["worker_contract"])
        worker_rows = cast(list[list[object]], worker["record_digest_preimage_rows"])
        expected_output = cast(dict[str, object], worker["output"])
        if not (
            len(worker_rows) == worker["completed_per_launch"] == 92
            and _digest(worker_rows) == worker["record_digest_sha256"]
            and expected_output["digest"] == worker["record_digest_sha256"]
            and len(_canonical_bytes(expected_output)) == worker["output_canonical_bytes"] == 102
            and _digest(expected_output) == worker["output_canonical_sha256"]
        ):
            return False

        node_contract = cast(dict[str, Any], supplement["node_contract"])
        if node_contract["collection"] != 28 or any(
            not _partition_record_ok(cast(dict[str, Any], partition))
            for partition in cast(dict[str, Any], node_contract["partitions"]).values()
        ):
            return False
        if not _mutation_contract_ok():
            return False

        expected_nodeids = [
            "test_graph_overflow_identity_contract",
            *(f"test_graph_overflow_semantics[case-{ordinal:02d}]" for ordinal in range(23)),
            "test_graph_overflow_event_is_singleton_bounded_and_private",
            "test_graph_overflow_repeat_reverse_and_input_immutability",
            "test_graph_overflow_exception_boundary_is_private_and_worker_catches_baseexception",
            "test_graph_overflow_clean_worker_is_bounded_deterministic_and_private",
        ]
        privacy = cast(dict[str, Any], supplement["privacy_contract"])
        if privacy["collect_nodeids"] != expected_nodeids:
            return False

        for recipe in _LEGACY_RECIPES:
            _build_fixture(recipe)
        for ordinal in range(10, 23):
            fixture = _build_supplemental_fixture(ordinal)
            if not _supplemental_shape_ok(fixture, _supplemental_recipe(ordinal)):
                return False
        deep_fixture = _build_fixture(_LEGACY_RECIPES[8])
        deep = cast(dict[str, Any], supplement["deep_ast_patch"])["assertions"]
        if any(
            _authority_graph_metrics(exit_.env)
            != (
                deep["charged_flow_containers"],
                deep["popped_mutable_containers"],
                deep["ast_terminal_roots"],
                deep["real_reachable_array_bindings"],
            )
            or _all_mutable_metrics(exit_.env)
            != (
                deep["all_mutable_containers_if_illegally_descended"],
                deep["array_bindings_if_illegally_descended"],
            )
            for exit_ in deep_fixture.normal_inputs
        ):
            return False

        forbidden = cast(
            list[str], privacy["forbidden_anywhere_in_collection_failure_argv_stdout_stderr"]
        )
        invalid = _canonical_bytes(_worker_payload({"ordinals": [], "extra": forbidden[0]}))
        return all(value.encode("ascii") not in invalid for value in forbidden)
    except BaseException:
        return False


def _event_observation(ordinal: int) -> tuple[bool, int]:
    try:
        if ordinal < len(_LEGACY_RECIPES):
            fixture = _build_fixture(_LEGACY_RECIPES[ordinal])
            fixture.detector._flow_meet_static_arrays(fixture.exits)
            expected = cast(
                int, _AUTHORITY["summary_schema"]["event_count_by_case"][fixture.recipe["id"]]
            )
            return _event_contract_ok(fixture.context, expected), expected
        supplemental_fixture = _build_supplemental_fixture(ordinal)
        recipe = _supplemental_recipe(ordinal)
        mode = cast(str, recipe["mode"])
        if mode == "under":
            for exit_ in supplemental_fixture.exits:
                supplemental_fixture.detector._flow_array_states_by_allocation(exit_.env)
        else:
            supplemental_fixture.detector._flow_meet_static_arrays(supplemental_fixture.exits)
        expected = cast(int, recipe["expected"]["event_count"])
        return _event_contract_ok(supplemental_fixture.context, expected), expected
    except BaseException:
        return False, -1


def _repeat_contract_ok() -> bool:
    try:
        rows: list[list[object]] = []
        for ordinals in (range(23), range(23), reversed(range(23))):
            for ordinal in ordinals:
                ok, event_count = _semantic_observation(ordinal)
                rows.append([ordinal, ok, event_count])
        contract = cast(
            dict[str, Any],
            cast(dict[str, Any], _SUPPLEMENTAL_AUTHORITY["oracle_contract"])["repeat"],
        )
        return len(rows) == cast(int, contract["execution_rows"]) and _digest(rows) == cast(
            str, contract["sha256"]
        )
    except BaseException:
        return False


def _worker_payload(payload: object) -> dict[str, object]:
    contract = cast(dict[str, Any], _SUPPLEMENTAL_AUTHORITY["worker_contract"])
    expected_input = cast(dict[str, Any], contract["input"])
    if not isinstance(payload, dict) or payload != expected_input:
        return {"completed": 0, "digest": _digest([]), "ok": False}
    rows: list[list[object]] = []
    completed = 0
    # Private operations normally run inside this production GC scope during
    # EndpointDetector.match. Keep its bounded, restoring policy here as well;
    # collecting every temporary comparison graph would dominate the worker's
    # run time without exercising a different flow operation.
    with endpoints_module._coalesced_flow_gc():
        for _ in range(cast(int, expected_input["repetitions"])):
            for order in cast(list[str], expected_input["orders"]):
                ordinals = cast(list[int], expected_input["ordinals"])
                selected = ordinals if order == "forward" else list(reversed(ordinals))
                for ordinal in selected:
                    ok, event_count = _worker_semantic_observation(ordinal)
                    rows.append([ordinal, ok, event_count])
                    completed += 1
    digest = _digest(rows)
    return {
        "completed": completed,
        "digest": digest,
        "ok": completed == contract["completed_per_launch"]
        and digest == contract["record_digest_sha256"],
    }


def test_graph_overflow_identity_contract() -> None:
    passed = _identity_contract_ok()
    assert passed


@pytest.mark.parametrize(
    "ordinal",
    [pytest.param(ordinal, id=f"case-{ordinal:02d}") for ordinal in range(23)],
)
def test_graph_overflow_semantics(ordinal: int) -> None:
    passed, _event_count = _semantic_observation(ordinal)
    assert passed


def _event_matrix_ok() -> bool:
    try:
        rows: list[list[int]] = []
        for ordinal in range(23):
            passed, event_count = _event_observation(ordinal)
            if not passed:
                return False
            rows.append([ordinal, event_count])
        contract = cast(dict[str, Any], _SUPPLEMENTAL_AUTHORITY["event_contract"])
        return _digest(rows) == cast(str, contract["vector_sha256"])
    except BaseException:
        return False


def test_graph_overflow_event_is_singleton_bounded_and_private() -> None:
    passed = _event_matrix_ok()
    assert passed


def test_graph_overflow_repeat_reverse_and_input_immutability() -> None:
    passed = _repeat_contract_ok()
    assert passed


def _exception_contract_ok() -> bool:
    original = _evaluate_case
    private_message = cast(str, _AUTHORITY["constants"]["context"]["source_content"])

    def observe(injected: BaseException, catches_in_body: bool) -> bool:
        def raise_injected(_recipe: dict[str, Any]) -> dict[str, object]:
            raise injected

        globals()["_evaluate_case"] = raise_injected
        if catches_in_body:
            return _semantic_observation(0) == (False, -1)
        try:
            _semantic_observation(0)
        except BaseException as propagated:
            return propagated is injected
        return False

    try:
        runtime_ok = observe(RuntimeError(private_message), True)
        interrupt_ok = observe(KeyboardInterrupt(private_message), False)
        system_exit = SystemExit(private_message)
        system_exit_ok = observe(system_exit, False) and system_exit.code is private_message
        worker_ok = True
        for error in (
            RuntimeError(private_message),
            KeyboardInterrupt(private_message),
            SystemExit(private_message),
        ):

            def raise_worker(
                _recipe: dict[str, Any],
                injected: BaseException = error,
            ) -> dict[str, object]:
                raise injected

            globals()["_evaluate_case"] = raise_worker
            worker_ok = worker_ok and _worker_semantic_observation(0) == (False, -1)
        return runtime_ok and interrupt_ok and system_exit_ok and worker_ok
    except BaseException:
        return False
    finally:
        globals()["_evaluate_case"] = original


def test_graph_overflow_exception_boundary_is_private_and_worker_catches_baseexception() -> None:
    passed = _exception_contract_ok()
    assert passed


_WORKER = r"""
import gc
import json
import runpy
import sys

result = {"completed": 0, "digest": "0" * 64, "ok": False}
try:
    namespace = runpy.run_path(sys.argv[1])
    payload = json.load(sys.stdin)
    gc_before = (gc.isenabled(), gc.get_threshold())
    candidate = namespace["_worker_payload"](payload)
    if (gc.isenabled(), gc.get_threshold()) != gc_before:
        raise RuntimeError("worker GC policy was not restored")
    if isinstance(candidate, dict):
        result = candidate
except BaseException:
    pass
sys.stdout.write(json.dumps(
    result,
    sort_keys=True,
    separators=(",", ":"),
    ensure_ascii=True,
    allow_nan=False,
))
"""

# The authority's worker contract still records the 15 s per-launch budget it was authored
# with. One launch takes 9-12 s on an idle machine and several times longer with every core
# saturated, so that budget failed without any regression. A launch now only has a hang guard,
# and _worker_work_bounded() proves the worker bounded by counted work instead of time.
_WORKER_HANG_GUARD_SECONDS = 600
# Counted production calls (tests/fixtures/wpbf_counted_work.py) allowed per unit of the graph
# that one private operation call receives (containers plus edges, as _authority_graph_profile
# walks it) and per call. Measured maxima: 19 calls per unit on the large authority graphs and
# about 1,400 calls on the smallest ones. The bound leaves room for implementation changes and
# still fails any operation whose work is not linear in its graph.
_WORK_PER_GRAPH_UNIT = 64
_WORK_PER_OPERATION = 4_096
_MEASURED_WORKER_OPERATIONS = ("_flow_meet_static_arrays", "_flow_array_states_by_allocation")


def _operation_graph_units(name: str, args: tuple[object, ...]) -> int:
    if name == "_flow_meet_static_arrays":
        exits = cast(tuple[endpoints_module._FlowStatementExit, ...], args[0])
        roots: list[object] = [*(exit_.env for exit_ in exits), *(exit_.value for exit_ in exits)]
    else:
        roots = [args[0]]
    profile = _authority_graph_profile(*roots)
    return cast(int, profile[1]) + cast(int, profile[5])


def _measured_worker_rows(
    ordinals: list[int],
) -> tuple[list[list[object]], list[list[tuple[int, int]]]]:
    """Run worker observations in-process; record (graph units, counted work) per operation call."""
    # Imported here, not at module level: the clean worker runs this file and must not load
    # the test-side instrumentation (nor depend on the launching directory to find it).
    from tests.fixtures.wpbf_counted_work import counted_production_calls

    records: list[tuple[int, int]] = []
    active = False

    def measured(name: str, original: Callable[..., object]) -> Callable[..., object]:
        def operation(self: EndpointDetector, *args: object, **kwargs: object) -> object:
            nonlocal active
            if active:
                return original(self, *args, **kwargs)
            units = _operation_graph_units(name, args)
            active = True
            try:
                result, calls = counted_production_calls(lambda: original(self, *args, **kwargs))
            finally:
                active = False
            records.append((units, calls))
            return result

        return operation

    originals = {name: EndpointDetector.__dict__[name] for name in _MEASURED_WORKER_OPERATIONS}
    rows: list[list[object]] = []
    work: list[list[tuple[int, int]]] = []
    try:
        for name, original in originals.items():
            setattr(EndpointDetector, name, measured(name, original))
        with endpoints_module._coalesced_flow_gc():
            for ordinal in ordinals:
                records.clear()
                ok, event_count = _worker_semantic_observation(ordinal)
                rows.append([ordinal, ok, event_count])
                work.append(list(records))
    finally:
        for name, original in originals.items():
            setattr(EndpointDetector, name, original)
    return rows, work


def _worker_work_bounded() -> bool:
    """The worker's private operations do bounded, deterministic work on the frozen input.

    Each ordinal's observation runs forward and reverse in-process, reproduces the authority's
    first 46 worker rows, does identical counted work in both orders, and every private
    operation call stays within _WORK_PER_GRAPH_UNIT counted calls per unit of its graph.
    """
    contract = cast(dict[str, Any], _SUPPLEMENTAL_AUTHORITY["worker_contract"])
    ordinals = cast(list[int], cast(dict[str, Any], contract["input"])["ordinals"])
    forward_rows, forward_work = _measured_worker_rows(ordinals)
    reverse_rows, reverse_work = _measured_worker_rows(list(reversed(ordinals)))
    expected_rows = cast(list[list[object]], contract["record_digest_preimage_rows"])
    calls = [call for ordinal_calls in forward_work for call in ordinal_calls]
    return bool(
        [*forward_rows, *reverse_rows] == expected_rows[: 2 * len(ordinals)]
        and all(forward_work)
        and forward_work == list(reversed(reverse_work))
        and all(
            0 < work <= _WORK_PER_GRAPH_UNIT * units + _WORK_PER_OPERATION
            for units, work in calls
        )
    )


def _worker_contract_ok() -> bool:
    try:
        contract = cast(dict[str, Any], _SUPPLEMENTAL_AUTHORITY["worker_contract"])
        stdin = _canonical_bytes(contract["input"]).decode("ascii")
        command = [sys.executable, "-B", "-c", _WORKER, str(Path(__file__).resolve())]
        launches = [
            subprocess.run(
                command,
                input=stdin,
                check=False,
                capture_output=True,
                text=True,
                timeout=_WORKER_HANG_GUARD_SECONDS,
            )
            for _ in range(cast(int, contract["launch_count"]))
        ]
        if not (
            len(launches) == 2
            and all(launch.returncode == 0 for launch in launches)
            and all(launch.stderr == "" for launch in launches)
            and launches[0].stdout == launches[1].stdout
            and all(
                len(launch.stdout.encode("utf-8")) <= contract["max_stdout_utf8_bytes"]
                for launch in launches
            )
        ):
            return False
        raw = launches[0].stdout
        result = json.loads(raw)
        if not (
            isinstance(result, dict)
            and tuple(sorted(result)) == ("completed", "digest", "ok")
            and isinstance(result.get("completed"), int)
            and not isinstance(result.get("completed"), bool)
            and _is_digest(result.get("digest"))
            and isinstance(result.get("ok"), bool)
            and _canonical_bytes(result).decode("ascii") == raw
        ):
            return False
        privacy = cast(dict[str, Any], _SUPPLEMENTAL_AUTHORITY["privacy_contract"])
        forbidden = cast(
            list[str],
            privacy["forbidden_anywhere_in_collection_failure_argv_stdout_stderr"],
        )
        surfaces = (
            *command,
            stdin,
            *(launch.stdout for launch in launches),
            *(launch.stderr for launch in launches),
        )
        if any(value in surface for value in forbidden for surface in surfaces):
            return False
        encoded = raw.encode("ascii")
        return bool(
            result == contract["output"]
            and len(encoded) == contract["output_canonical_bytes"]
            and hashlib.sha256(encoded).hexdigest().upper() == contract["output_canonical_sha256"]
            and _worker_work_bounded()
        )
    except BaseException:
        return False


def test_graph_overflow_clean_worker_is_bounded_deterministic_and_private() -> None:
    passed = _worker_contract_ok()
    assert passed
