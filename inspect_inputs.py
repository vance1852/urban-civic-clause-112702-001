"""读取本地工程资料并检查交付文件之间的关联。"""
from pathlib import Path
import json

ROOT = Path(__file__).resolve().parent
FILES = ['policies/common-1.rule', 'policies/common-2.rule', 'policies/city-1.rule', 'policies/city-2.rule', 'policies/north-1.rule', 'policies/south-1.rule', 'policies/north-2.rule', 'policies/south-2.rule', 'policies/north-draft.rule', 'dispatch.json', 'applications.json', 'signoffs.json']


def read(name):
    return json.loads((ROOT / name).read_text(encoding='utf-8'))


def lines(name):
    return [json.loads(line) for line in (ROOT / name).read_text(encoding='utf-8').splitlines() if line.strip()]


def inspect():
    rows = read('applications.json')
    routes = read('dispatch.json')
    signoff = read('signoffs.json')[0]
    first, replacement, correction = [r for r in rows if r['id'] == signoff['application']]
    assert [r['rev'] for r in (first, replacement, correction)] == [1, 2, 3]
    assert first['items'][1]['facts'].keys() < replacement['items'][1]['facts'].keys()
    assert len({r['received'] for r in (first, replacement, correction)}) == 1
    assert first['received'] < routes[0]['through'] < routes[2]['from_day']
    assert signoff['item'] == first['items'][0]['id']
    assert (ROOT / 'policies/common-1.rule').read_text(encoding='utf-8') != (ROOT / 'policies/common-2.rule').read_text(encoding='utf-8')
    return f'{len(rows)} 份申请修订，{len(routes)} 项路由，含跨版本签发凭据'


if __name__ == '__main__':
    print(inspect())
