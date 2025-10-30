rule PDF_Contains_JavaScript
{
    meta:
        description = "Detects embedded JavaScript in PDF"
        author = "Cyber Awareness Project"
        severity = "high"
    strings:
        $js1 = "/JavaScript"
        $js2 = "/JS"
    condition:
        any of them
}

rule PDF_Suspicious_Actions
{
    meta:
        description = "Detects suspicious auto-execution actions in PDF"
        author = "Cyber Awareness Project"
        severity = "high"
    strings:
        $a1 = "/OpenAction"
        $a2 = "/AA"
        $a3 = "/Launch"
    condition:
        any of them
}

rule PDF_Embedded_Files
{
    meta:
        description = "Detects embedded files/attachments in PDF"
        author = "Cyber Awareness Project"
        severity = "medium"
    strings:
        $f1 = "/EmbeddedFile"
        $f2 = "/Filespec"
    condition:
        any of them
}

rule PDF_Encryption_Or_Obfuscation
{
    meta:
        description = "Detects encrypted or obfuscated PDF streams"
        author = "Cyber Awareness Project"
        severity = "medium"
    strings:
        $e1 = "/Encrypt"
        $e2 = "/FlateDecode"
        $e3 = "/ASCIIHexDecode"
        $e4 = "/ASCII85Decode"
    condition:
        any of them
}

rule PDF_Suspicious_URIs
{
    meta:
        description = "Detects suspicious URLs inside PDF"
        author = "Cyber Awareness Project"
        severity = "medium"
    strings:
        $u1 = "http://"
        $u2 = "https://"
        $u3 = "ftp://"
    condition:
        any of them
}
