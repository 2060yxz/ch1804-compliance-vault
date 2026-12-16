"""生成 ≥200 条合成脱敏样本（含边界：带空格/连字符号码、地址混写、外文姓名）。

每条一行 JSON：{"id":1,"text":"...","spans":[{"type":"phone","value":"..."}]}
只用合成数据，不含任何真实个人信息。
"""
import json, os, random

random.seed(20261216)

SURNAME = "王李张刘陈杨黄赵周吴徐孙马朱胡郭何高林罗郑梁谢宋唐许韩冯邓曹彭曾肖田董袁潘于蒋蔡余杜叶程苏魏吕丁任沈姚卢姜崔钟谭陆汪范金石廖贾夏韦付方白邹孟熊秦邱江尹薛闫段雷侯龙史陶黎贺顾毛郝龚邵万钱严覃武戴莫孔向汤"
GIVEN = "伟芳娜秀英敏静丽强磊军洋勇艳杰娟涛明超秀霞平刚桂英建国志强晓明春梅海燕文博子涵雨欣浩然思远嘉怡"
CITIES = ["北京", "上海", "广州", "深圳", "杭州", "成都", "武汉", "西安"]
DISTRICTS = ["朝阳区", "海淀区", "浦东新区", "天河区", "南山区", "西湖区", "武侯区", "雁塔区"]
STREETS = ["望京街道", "中关村街道", "张江镇", "石牌街道", "粤海街道", "文三路", "玉林街道", "小寨路"]
FOREIGN = ["Александр Иванов", "Maria Garcia", "Jean-Luc Picard", "김민수", "Yuki Tanaka"]


def rnd_phone():
    head = random.choice(["138", "139", "150", "151", "158", "166", "176", "186", "199"])
    body = "".join(random.choice("0123456789") for _ in range(8))
    s = head + body
    style = random.choice(["plain", "dash", "space", "space4", "country"])
    if style == "plain":
        return s
    if style == "dash":
        return s[:3] + "-" + s[3:7] + "-" + s[7:]
    if style == "space":
        return s[:3] + " " + s[3:7] + " " + s[7:]
    if style == "space4":
        return s[:3] + " " + s[3:7] + " " + s[7:]
    return "+86 " + s[:3] + " " + s[3:7] + " " + s[7:]


def rnd_id():
    body = "".join(random.choice("0123456789") for _ in range(17))
    return body + random.choice("0123456789X")


def rnd_bank():
    return "".join(random.choice("0123456789") for _ in range(random.choice([16, 19])))


def rnd_name():
    return random.choice(SURNAME) + "".join(random.choice(GIVEN) for _ in range(random.choice([1, 2])))


def rnd_addr():
    return (random.choice(CITIES) + "市" + random.choice(DISTRICTS)
            + random.choice(STREETS) + str(random.randint(1, 999)) + "号"
            + str(random.randint(1, 30)) + "栋" + str(random.randint(101, 2508)) + "室")


def build(i):
    kind = i % 12
    spans = []
    if kind in (0, 3, 6, 9):
        ph, nm = rnd_phone(), rnd_name()
        text = "联系人：%s，手机 %s，想报名望京站。" % (nm, ph)
        spans = [{"type": "name", "value": nm}, {"type": "phone", "value": ph}]
    elif kind in (1, 7):
        ph, addr = rnd_phone(), rnd_addr()
        text = "我叫%s，住%s，电话%s，随时可以到站。" % (rnd_name(), addr, ph)
        spans = [{"type": "phone", "value": ph}, {"type": "address", "value": addr}]
        spans.append({"type": "name", "value": text[2:text.index("，")]})
    elif kind in (2, 8):
        idc, ph = rnd_id(), rnd_phone()
        text = "身份核验用身份证 %s，联系号码 %s。" % (idc, ph)
        spans = [{"type": "idcard", "value": idc}, {"type": "phone", "value": ph}]
    elif kind == 4:
        bank = rnd_bank()
        text = "工资卡号 %s，开户行北京。" % bank
        spans = [{"type": "bank", "value": bank}]
    elif kind == 5:
        f = random.choice(FOREIGN)
        text = "%s 咨询骑手报名，联系邮箱 a@b.com。" % f
        spans = []
    elif kind == 10:
        addr, nm = rnd_addr(), rnd_name()
        text = "收件人 %s先生，地址 %s。" % (nm, addr)
        spans = [{"type": "address", "value": addr}]
        spans.append({"type": "name", "value": nm + "先生"})
    else:
        idc, addr = rnd_id(), rnd_addr()
        text = "身份证 %s，现住 %s，需要安排面试。" % (idc, addr)
        spans = [{"type": "idcard", "value": idc}, {"type": "address", "value": addr}]
    return {"id": i, "text": text, "spans": spans}


def main():
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out = os.path.join(here, "samples", "masking_samples.jsonl")
    rows = [build(i) for i in range(1, 241)]
    with open(out, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    n_spans = sum(len(r["spans"]) for r in rows)
    print("samples=%d spans=%d -> %s" % (len(rows), n_spans, out))


if __name__ == "__main__":
    main()
