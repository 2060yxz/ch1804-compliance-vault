"""脱敏工具库：识别手机号 / 身份证 / 银行卡 / 详细地址 / 中文姓名，
替换为〔类型_序号〕占位符，可在受控环境回填（restore 需权限）。
"""
import re

LABEL = {"phone": "手机", "idcard": "身份证", "bank": "银行卡", "address": "地址", "name": "姓名"}

PHONE = re.compile(r"(?<!\d)(?:\+?86[-\s]?)?1[3-9]\d[-\s]?\d{4}[-\s]?\d{4}(?!\d)")
IDCARD = re.compile(r"(?<![0-9A-Za-z])(\d{17}[\dXx])(?![0-9A-Za-z])")
BANK = re.compile(r"(?<!\d)(\d{16,19})(?!\d)")
ADDR = re.compile(
    r"[\u4e00-\u9fa5]{2,4}(?:省|自治区|市)"
    r"(?:[\u4e00-\u9fa5]{2,8}(?:区|县|市))?"
    r"(?:[\u4e00-\u9fa5]{2,10}(?:镇|乡|街道))?"
    r"(?:[\u4e00-\u9fa5A-Za-z0-9]{2,20}(?:路|街|巷|大道|弄|胡同))?"
    r"(?:[\u4e00-\u9fa5A-Za-z0-9]{1,12}(?:号|栋|幢|单元|室|楼))*"
)
ADDR_WEAK = re.compile(
    r"[\u4e00-\u9fa5]{2,8}(?:区|县)[\u4e00-\u9fa5]{2,10}(?:街道|镇|乡)"
    r"(?:[\u4e00-\u9fa5A-Za-z0-9]{1,12}(?:号|栋|幢|单元|室|楼))*"
)

SURNAMES = set(
    "赵钱孙李周吴郑王冯陈褚卫蒋沈韩杨朱秦尤许何吕施张孔曹严华金魏陶姜戚谢邹喻柏水"
    "窦章云苏潘葛奚范彭郎鲁韦昌马苗凤花方俞任袁柳酆鲍史唐费廉岑薛雷贺倪汤滕殷罗毕郝邬安常"
    "乐于时傅皮卞齐康伍余元卜顾孟平黄和穆萧尹姚邵湛汪祁毛禹狄米贝明臧计伏成戴谈宋茅庞熊纪舒"
    "屈项祝董梁杜阮蓝闵席季麻强贾路娄危江童颜郭梅盛林刁钟徐邱骆高夏蔡田樊胡凌霍虞万支柯昝管"
    "卢莫经房裘缪干解应宗丁宣贲邓郁单杭洪包诸左石崔吉钮龚程嵇邢滑裴陆荣翁荀羊於惠甄曲家封芮"
    "羿储靳汲邴糜松井段富巫乌焦巴弓牧隗山谷车侯宓蓬全郗班仰秋仲伊宫宁仇栾暴甘钭厉戎祖武符刘"
    "景詹束龙叶幸司韶郜黎蓟薄印宿白怀蒲邰从鄂索咸籍赖卓蔺屠蒙池乔阴鬱胥能苍双闻莘党翟谭贡劳"
    "逄姬申扶堵冉宰郦雍卻璩桑桂濮牛寿通边扈燕冀郏浦尚农温别庄晏柴瞿阎充慕连茹习宦艾鱼容向古"
    "易慎戈廖庾终暨居衡步都耿满弘匡国文寇广禄阙东欧殳沃利蔚越夔隆师巩厍聂晁勾敖融冷訾辛阚那"
    "简饶空曾毋沙乜养鞠须丰巢关蒯相查后荆红游竺权逯盖益桓公"
)
NAME_AFTER = re.compile(r"[\u4e00-\u9fa5]{2,12}(?:先生|女士|小姐|师傅|同学)")
NAME_CTX = re.compile(r"(?:姓名|联系人|收件人|我叫|名字)[:：\s]*([\u4e00-\u9fa5]{2,4})")


def _name_hits(text):
    hits = []
    for m in NAME_CTX.finditer(text):
        hits.append((m.start(1), m.end(1), m.group(1)))
    for m in NAME_AFTER.finditer(text):
        s, e = m.span()
        cand = text[s:e]
        core = re.sub(r"(先生|女士|小姐|师傅|同学)$", "", cand)
        if core and core[0] in SURNAMES:
            hits.append((s, e, cand))
    # 裸姓名：姓 + 1~2 字，且左右不是中文（避免吃掉句子）
    for i, ch in enumerate(text):
        if ch not in SURNAMES or i == 0:
            continue
        if not ("\u4e00" <= text[i - 1] <= "\u9fa5"):
            continue
        left_ok = i >= 2 and text[i - 1] in "：:，,。 、【】()（）"
        if not left_ok:
            continue
        for ln in (3, 2):
            cand = text[i:i + ln]
            if len(cand) == ln and all("\u4e00" <= c <= "\u9fa5" for c in cand):
                if cand in SURNAMES or any(c in SURNAMES for c in cand[1:]):
                    continue
                hits.append((i, i + ln, cand))
                break
    return hits


def _dedup(hits):
    hits.sort(key=lambda h: (h[0], -(h[1] - h[0])))
    out = []
    for h in hits:
        if out and h[0] < out[-1][1]:
            continue
        out.append(h)
    return out


def mask(text: str):
    """返回 (脱敏文本, 回填映射)。"""
    spans = []
    for m in PHONE.finditer(text):
        spans.append((m.start(), m.end(), "phone", m.group(0)))
    for m in IDCARD.finditer(text):
        spans.append((m.start(), m.end(), "idcard", m.group(1)))
    for m in BANK.finditer(text):
        spans.append((m.start(), m.end(), "bank", m.group(1)))
    for pat in (ADDR, ADDR_WEAK):
        for m in pat.finditer(text):
            spans.append((m.start(), m.end(), "address", m.group(0)))
    for s, e, v in _name_hits(text):
        spans.append((s, e, "name", v))
    spans = _dedup(spans)
    mapping, out, last, counter = {}, [], 0, {}
    for s, e, typ, raw in spans:
        out.append(text[last:s])
        n = counter[typ] = counter.get(typ, 0) + 1
        ph = "〔%s_%d〕" % (LABEL[typ], n)
        mapping[ph] = raw
        out.append(ph)
        last = e
    out.append(text[last:])
    return "".join(out), mapping


def restore(masked: str, mapping: dict, allowed: bool = False) -> str:
    """受控回填：无权限直接拒绝。"""
    if not allowed:
        raise PermissionError("restore requires approved permission")
    for ph, raw in mapping.items():
        masked = masked.replace(ph, raw)
    return masked
