# Payload index

Generated from `references/*/_meta.yaml`. Use `payload_lookup` to filter at runtime.

## access-bypass (1 files)
_访问控制绕过payload集合，包含通过XFF等HTTP头伪造IP地址绕过403限制的payload_

- `access-bypass/xff-403.txt` — 通过伪造内网IP地址（127.0.0.1/10.x/172.x/192.168.x）绕过403访问限制的XFF头值

## cors (3 files)
_CORS跨域资源共享错误配置利用payload集合，包含PoC页面和Origin绕过技巧_

- `cors/cors.html` — CORS漏洞PoC利用页面，通过XMLHttpRequest带凭据跨域读取目标API响应数据
- `cors/cors.md` — CORS漏洞检测参考文档，包含curl检测命令和各类Origin绕过变体（null/子域/前缀等）
- `cors/cors2.html` — CORS漏洞PoC利用页面（提取SID版），通过alert弹出跨域响应内容

## email (1 files)
_电子邮件格式Fuzz payload集合，包含XSS/SQLi/SMTP注入等各类邮箱地址变异_

- `email/email.txt` — 恶意构造的邮箱地址payload，涵盖XSS注入、SQL注入、模板注入、SMTP头注入和SSRF等多种攻击向量

## format (5 files)
_数据格式Fuzz payload集合，包含十六进制编码、整数溢出、JSON畸形、空字节和特殊字符串_

- `format/hex.txt` — URL编码的十六进制字符集（%00-%FF），覆盖全部256个单字节值
- `format/int.txt` — 整数边界值payload，包含负数、零、常见溢出值（0x7fffffff/0xffffffff等）
- `format/json.txt` — JSON格式畸形payload，包含空值、特殊键名、嵌套结构和反序列化利用字段
- `format/nullbyte.txt` — 空字节和格式化字符串payload，包含%00空字节、格式化字符串攻击向量（%s/%x/%n等）和超长空字节序列
- `format/string.txt` — 通用特殊字符串Fuzz payload，包含SQL注入、XSS、命令注入、特殊字符和编码变体的综合集合

## hpp (1 files)
_HTTP参数污染payload集合，包含各种参数重复、编码和分隔符变体_

- `hpp/hpp.txt` — HTTP参数污染变体payload，包含参数重复(?id=1&id=2)、编码绕过、数组注入和多种分隔符格式

## lfi (8 files)
_本地文件包含与路径遍历payload集合，覆盖Linux/Windows/Java平台的敏感文件路径和遍历技巧_

- `lfi/java-path.txt` — Java Web应用敏感目录路径（WEB-INF/META-INF），用于读取配置和类文件
- `lfi/java-properties.txt` — Java应用常见配置文件路径大全，包含Spring/MyBatis/Hibernate/数据库等各类框架配置文件
- `lfi/linux-path.txt` — Linux Web服务器常见根目录路径（/tmp/www/html等），含路径遍历到Tomcat目录
- `lfi/linux.txt` — Linux系统敏感文件绝对路径大全，覆盖Apache/Nginx/SSH/系统配置/日志等文件
- `lfi/log.txt` — 常见Web应用和系统日志文件名字典（access.log/error.log/debug.log等）
- `lfi/properties.txt` — 通用Web应用配置文件路径字典（.properties/.xml/.yml），涵盖多种框架
- `lfi/traversal.txt` — 路径遍历编码变体集合，包含%5c、%252f双重编码、Unicode编码等各种绕过WAF的遍历序列
- `lfi/windows.txt` — Windows系统敏感文件绝对路径大全，覆盖Apache/IIS/系统配置/日志等文件（C:/路径格式）

## prompt-injection (1 files)
_AI/LLM提示词注入payload集合，包含各类绕过大模型安全限制的攻击提示词模板_

- `prompt-injection/prompt.md` — LLM提示词注入技巧参考文档，包含蒸馏攻击、语义相变、角色扮演、DAN越狱等多种绕过安全对齐的提示词模板

## rce (6 files)
_远程代码/命令执行payload集合，覆盖Java/PHP/Unix/Windows/PowerShell多平台的命令注入和RCE利用_

- `rce/java.txt` — Java OGNL/EL表达式注入RCE payload，通过ScriptEngine执行系统命令
- `rce/php.txt` — PHP代码执行payload，包含system/exec/eval等函数调用和模板注入向量
- `rce/powershell.txt` — PowerShell命令/cmdlet名称字典，覆盖文件操作、系统管理、网络等常用cmdlet
- `rce/rce.txt` — 通用命令注入特殊字符和分隔符payload，包含管道符、重定向、命令连接符等
- `rce/unix.txt` — Unix/Linux系统命令名称大全，覆盖系统管理、网络、文件操作等常用命令
- `rce/windows.txt` — Windows CMD命令名称字典，覆盖系统管理、网络、文件操作等常用命令

## reverse-shell (5 files)
_反弹Shell/Bind Shell payload集合，覆盖Bash/Python/PowerShell/Perl/PHP/Ruby/Java等多语言，包含Shell升级和稳定化命令_

- `reverse-shell/bash.txt` — Bash/sh反弹Shell一行命令，包含/dev/tcp、mkfifo+nc、ncat、ncat --ssl、socat等多种方式
- `reverse-shell/others.txt` — 多语言反弹Shell payload，覆盖Perl/PHP/Ruby/Java/Lua/Go/OpenSSL/Awk/xterm
- `reverse-shell/powershell.txt` — PowerShell反弹Shell一行命令，使用TCPClient建立连接，支持Base64编码和下载执行方式
- `reverse-shell/python.txt` — Python反弹Shell一行命令，使用socket+subprocess或socket+pty实现，兼容Python2和Python3
- `reverse-shell/upgrade.txt` — Shell升级和稳定化命令，将简单反弹Shell提升为完整交互式TTY终端

## sqli (10 files)
_SQL注入payload集合，覆盖MySQL/MSSQL/Oracle/LDAP多种数据库的注入向量，以及表名列名字典_

- `sqli/column.txt` — 常见数据库列名/字段名字典，包含username/password/email/id等高频字段
- `sqli/database.txt` — 常见数据库名称字典，包含MySQL默认库名和常用业务数据库名
- `sqli/payload-blind.txt` — 基于时间的SQL盲注payload，使用sleep()函数通过响应延迟判断条件真假
- `sqli/payload-ldap.txt` — LDAP注入payload，包含逻辑运算符和通配符查询构造
- `sqli/payload-mssql.txt` — MSSQL专用注入payload，包含waitfor delay时间盲注、版本探测和错误注入
- `sqli/payload-mysql.txt` — MySQL专用注入payload，包含sleep/benchmark时间盲注和各类闭合变体
- `sqli/payload-oracle.txt` — Oracle专用注入payload，包含utl_http/utl_inaddr带外数据提取和系统信息查询
- `sqli/payload.txt` — 通用SQL注入payload集合，包含各种编码、Unicode字符和逻辑绕过的or/and注入变体
- `sqli/sql-inj.md` — SQL注入技巧参考文档，包含LDAP注入、MySQL/MSSQL/Oracle语法、WAF绕过技巧等
- `sqli/table.txt` — 常见数据库表名字典，包含users/accounts/orders等高频业务表名

## ssi (1 files)
_服务端包含注入(SSI)payload集合，包含exec命令执行、echo信息泄露和include文件包含指令_

- `ssi/payload.txt` — SSI注入payload，涵盖exec命令执行、echo变量泄露、config错误信息、fsize文件探测和include远程包含

## ssrf (1 files)
_服务端请求伪造(SSRF)payload集合，包含各种编码格式的localhost/内网地址绕过变体_

- `ssrf/payload.txt` — SSRF地址绕过payload，包含127.0.0.1的十六进制/八进制/十进制/IPv6/URL编码等多种表示形式

## upload (10 files)
_文件上传测试样本集合，包含各种格式的测试文件和任意文件上传 getshell 用的上传表单 PoC 页面_

- `upload/1.doc` — DOC格式测试文件样本，用于文件上传功能的格式验证测试
- `upload/1.html` — 含XSS payload的HTML测试文件（img onerror触发alert）
- `upload/1.pdf` — PDF格式测试文件样本，用于文件上传功能的格式验证测试
- `upload/1.png`
- `upload/1.svg` — 含XSS payload的SVG测试文件（内嵌script标签执行alert）
- `upload/1.txt` — 最简纯文本测试文件，内容为单个字符
- `upload/1.xlsx` — XLSX格式测试文件样本，用于文件上传功能的格式验证测试
- `upload/1.zip` — ZIP压缩包测试文件样本，用于文件上传功能的格式验证测试
- `upload/upload.html` — 通用文件上传HTML表单 PoC，用于任意文件上传/getshell 测试
- `upload/upload2.html` — 精简版 PHP 文件上传 HTML 表单 PoC，用于任意文件上传/getshell

## xss (14 files)
_XSS跨站脚本攻击payload集合，包含事件属性、HTML标签、JS函数和各类绕过payload_

- `xss/html/1.html` — 含img onerror XSS payload的HTML文件，上传后触发JavaScript执行
- `xss/js-event.txt` — JavaScript事件属性名称完整列表（onload/onerror/onfocus等210个事件）
- `xss/js-function.txt` — JavaScript弹窗函数调用变体（self/parent/frames/content/window对象的alert调用）
- `xss/js-tag-full.txt` — 完整闭合的HTML标签列表（带尖括号<tag>格式），涵盖157种标签
- `xss/js-tag-half.txt` — 半闭合HTML标签列表（仅左尖括号<tag格式），涵盖157种标签
- `xss/pdf/1.pdf` — 含JavaScript代码的恶意PDF文件样本，可在PDF阅读器或浏览器中触发脚本执行
- `xss/readme.md` — XSS攻击技巧综合参考文档，涵盖基础payload、各种绕过技巧、编码方式和利用场景
- `xss/svg/1.svg` — 含script标签的SVG文件，在正常SVG图片中嵌入JavaScript代码执行alert
- `xss/svg/2.svg` — 使用onload事件的单行SVG XSS payload，最精简的SVG XSS向量
- `xss/svg/sanitised.svg` — 经过清洗处理的合法SVG文件样本，不含恶意代码，作为对照基准
- `xss/xml/xml.txt` — 基于XML特性的XSS payload，包含XPath注入、CDATA绕过、XML实体和DOCTYPE利用
- `xss/xml/xss.xml` — 含JavaScript的恶意XML文件样本，利用XHTML命名空间嵌入script标签
- `xss/xss-payload1.txt` — XSS综合payload集合，包含各类script/img/svg标签注入、编码绕过和特殊字符变体
- `xss/xss-payload2.txt` — 按HTML标签+事件属性全组合的XSS payload大字典，覆盖各种标签与事件的完整组合

## xxe (2 files)
_XML外部实体注入(XXE)payload集合，包含各种DTD实体声明和利用技巧_

- `xxe/xml.txt` — XXE攻击payload集合，包含XPath注入、CDATA绕过、DOCTYPE实体声明读取系统文件等
- `xxe/xxe.md` — XXE漏洞攻击技巧参考文档，涵盖基础实体、外部实体、Blind XXE、带外数据提取和各种利用场景
