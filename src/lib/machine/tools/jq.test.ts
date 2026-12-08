// jq on the workstation, checked against the behaviour documented in the jq 1.7 manual
// (https://jqlang.org/manual/v1.7/): its examples, its output formatting (two-space pretty print,
// -c compact, -r raw), its error wording and exit codes as the jq 1.7.1 source writes them
// (main.c: the last input's status, 5 for a runtime or input parse error, 3 for a compile error,
// 2 for usage or a file it cannot open; jv_aux.c, execute.c and builtin.c for the messages; parser.y
// and locfile.c for compile errors), and the CloudTrail idioms analysts type.
import { describe, it, expect } from "vitest";
import { createShell, run } from "../shell";
import type { MachineImage, ShellState } from "../types";

const RECORDS = JSON.stringify({
  Records: [
    { eventTime: "2026-03-14T02:10:07Z", eventName: "GetCallerIdentity", sourceIPAddress: "203.0.113.9", userIdentity: { type: "IAMUser", userName: "ci", accessKeyId: "AKIAEXAMPLE000000001" } },
    { eventTime: "2026-03-14T02:09:58Z", eventName: "ListBuckets", sourceIPAddress: "203.0.113.9", userIdentity: { type: "IAMUser", userName: "ci", accessKeyId: "AKIAEXAMPLE000000001" }, errorCode: "AccessDenied" },
    { eventTime: "2026-03-14T02:11:30Z", eventName: "AssumeRole", sourceIPAddress: "192.0.2.10", userIdentity: { type: "IAMUser", userName: "ci", accessKeyId: "AKIAEXAMPLE000000001" }, responseElements: { credentials: { accessKeyId: "ASIAEXAMPLE000000002" } } },
  ],
});

const image: MachineImage = {
  id: "jq-test", host: "bench", user: "analyst", home: "/home/analyst", cwd: "/data", now: "2026-03-14T10:00:00Z", tools: ["jq"],
  files: {
    "/data/ct.json": { content: RECORDS },
    "/data/ct.json.gz": { content: RECORDS, size: 300 },
    "/data/two.json": { content: '{"a":1}\n{"a":2}\n' },
    "/data/bad.json": { content: '{"a":1}\n{"a":' },
    "/data/keys.json": { content: '{"AccessKeyMetadata":[{"UserName":"ci","AccessKeyId":"AKIAEXAMPLE000000001","Status":"Inactive","CreateDate":"2025-01-09T10:00:00+00:00"},{"UserName":"ci","AccessKeyId":"AKIAEXAMPLE000000003","Status":"Active","CreateDate":"2026-03-14T02:31:07+00:00"}]}\n' },
  },
};

let st: ShellState = createShell(image);
const sh = (l: string) => { const r = run(l, st); st = r.state; return r.output; };
const code = () => st.status;

describe("jq: output formatting", () => {
  it("pretty prints with two spaces, keeps key order, and -c compacts with no spaces", () => {
    expect(sh(`echo '{"b":1,"a":[1,2],"c":{},"d":[]}' | jq .`)).toBe('{\n  "b": 1,\n  "a": [\n    1,\n    2\n  ],\n  "c": {},\n  "d": []\n}');
    expect(sh(`echo '{"b":1,"a":[1,2]}' | jq -c .`)).toBe('{"b":1,"a":[1,2]}');
    expect(sh(`echo '{"b":1,"a":2}' | jq -S -c .`)).toBe('{"a":2,"b":1}');
    expect(sh(`echo '{"10":1,"a":2}' | jq -c .`)).toBe('{"10":1,"a":2}');
  });

  it("-r prints strings raw; -j joins without newlines; --tab indents with tabs", () => {
    expect(sh(`echo '"a\\tb"' | jq .`)).toBe('"a\\tb"');
    expect(sh(`echo '["x","y"]' | jq -r '.[]'`)).toBe("x\ny");
    expect(sh(`echo '["x","y"]' | jq -j '.[]'`)).toBe("xy");
    expect(sh(`echo '{"a":1}' | jq --tab .`)).toBe('{\n\t"a": 1\n}');
  });

  it("reads several JSON texts from one input, and several files", () => {
    expect(sh(`jq -c .a two.json`)).toBe("1\n2");
    expect(sh(`jq -s -c 'map(.a)' two.json`)).toBe("[1,2]");
    expect(sh(`jq -c '.a' two.json two.json | wc -l`)).toBe("4");
  });
});

describe("jq: the language", () => {
  it("paths, iteration, optional access and alternatives", () => {
    expect(sh(`jq -r '.Records[].eventName' ct.json`)).toBe("GetCallerIdentity\nListBuckets\nAssumeRole");
    expect(sh(`jq -r '.Records[0].userIdentity.accessKeyId' ct.json`)).toBe("AKIAEXAMPLE000000001");
    expect(sh(`jq -r '.Records[-1]["eventName"]' ct.json`)).toBe("AssumeRole");
    expect(sh(`jq -r '.Records[] | .errorCode // "-"' ct.json`)).toBe("-\nAccessDenied\n-");
    expect(sh(`jq -c '.Records[1:] | map(.eventName)' ct.json`)).toBe('["ListBuckets","AssumeRole"]');
    expect(sh(`echo '[1,[2]]' | jq -c '.[] | .[0]?'`)).toBe("2");
  });

  it("select, comparisons, string tests and regular expressions", () => {
    expect(sh(`jq -r '.Records[] | select(.errorCode) | .eventName' ct.json`)).toBe("ListBuckets");
    expect(sh(`jq -r '.Records[] | select(.eventName | startswith("Get")) | .eventTime' ct.json`)).toBe("2026-03-14T02:10:07Z");
    expect(sh(`jq -r '.Records[] | select(.sourceIPAddress | test("^203\\\\.")) | .eventName' ct.json`)).toBe("GetCallerIdentity\nListBuckets");
    expect(sh(`jq -r '.Records[] | select(.eventName == "AssumeRole" and .sourceIPAddress != "203.0.113.9") | .responseElements.credentials.accessKeyId' ct.json`)).toBe("ASIAEXAMPLE000000002");
    expect(sh(`jq -c '[.Records[] | .eventName | contains("Role")]' ct.json`)).toBe("[false,false,true]");
    expect(sh(`echo '"arn:aws:sts::111122223333:assumed-role/reader/botocore-session-1"' | jq -c 'capture("assumed-role/(?<role>[^/]+)/(?<session>.+)")'`)).toBe('{"role":"reader","session":"botocore-session-1"}');
  });

  it("length, sort_by, group_by, unique, min_by and the counting idiom", () => {
    expect(sh(`jq '.Records | length' ct.json`)).toBe("3");
    expect(sh(`jq -r '.Records | sort_by(.eventTime) | .[].eventName' ct.json`)).toBe("ListBuckets\nGetCallerIdentity\nAssumeRole");
    expect(sh(`jq -c '.Records | group_by(.sourceIPAddress) | map({ip: .[0].sourceIPAddress, n: length})' ct.json`)).toBe('[{"ip":"192.0.2.10","n":1},{"ip":"203.0.113.9","n":2}]');
    expect(sh(`jq -c '[.Records[].sourceIPAddress] | unique' ct.json`)).toBe('["192.0.2.10","203.0.113.9"]');
    expect(sh(`jq -r '.Records | min_by(.eventTime) | .eventTime' ct.json`)).toBe("2026-03-14T02:09:58Z");
    expect(sh(`echo '[3,1,2]' | jq -c 'sort, (add), (map(. * 2)), (map(select(. > 1)))'`)).toBe("[1,2,3]\n6\n[6,2,4]\n[3,2]");
  });

  it("object construction, interpolation, @tsv and @csv", () => {
    expect(sh(`jq -c '.Records[0] | {eventName, ip: .sourceIPAddress, (.eventName): 1}' ct.json`)).toBe('{"eventName":"GetCallerIdentity","ip":"203.0.113.9","GetCallerIdentity":1}');
    expect(sh(`jq -r '.Records[] | "\\(.eventTime) \\(.eventName)"' ct.json | head -1`)).toBe("2026-03-14T02:10:07Z GetCallerIdentity");
    expect(sh(`jq -r '.Records[] | [.eventTime, .eventName, .errorCode] | @tsv' ct.json | head -2`)).toBe("2026-03-14T02:10:07Z\tGetCallerIdentity\t\n2026-03-14T02:09:58Z\tListBuckets\tAccessDenied");
    expect(sh(`echo '["a,b","c\\"d",1,null,true]' | jq -r @csv`)).toBe('"a,b","c""d",1,,true');
    expect(sh(`echo '{"a":[1,2]}' | jq -c '{a: .a | length}'`)).toBe('{"a":2}');
    expect(sh(`echo '{"a":[1,2]}' | jq -c '{x: (1,2)}'`)).toBe('{"x":1}\n{"x":2}');
  });

  it("variables, reduce, if, keys, to_entries, del and assignment", () => {
    expect(sh(`jq -r '.Records[] | .userIdentity.userName as $u | "\\($u):\\(.eventName)"' ct.json | head -1`)).toBe("ci:GetCallerIdentity");
    expect(sh(`echo '[1,2,3]' | jq 'reduce .[] as $x (0; . + $x)'`)).toBe("6");
    expect(sh(`echo '[1,5]' | jq -c 'map(if . > 2 then "big" elif . == 1 then "one" else "x" end)'`)).toBe('["one","big"]');
    expect(sh(`echo '{"b":1,"a":2}' | jq -c 'keys, keys_unsorted, to_entries'`)).toBe('["a","b"]\n["b","a"]\n[{"key":"b","value":1},{"key":"a","value":2}]');
    expect(sh(`echo '{"a":1,"b":{"c":2}}' | jq -c 'del(.b.c), (.b.c |= . + 1), (.a = 9)'`)).toBe('{"a":1,"b":{}}\n{"a":1,"b":{"c":3}}\n{"a":9,"b":{"c":2}}');
    expect(sh(`jq -c --arg k AKIAEXAMPLE000000003 '.AccessKeyMetadata[] | select(.AccessKeyId == $k) | {Status, CreateDate}' keys.json`)).toBe('{"Status":"Active","CreateDate":"2026-03-14T02:31:07+00:00"}');
  });

  it("dates, -n with inputs, -e and the generator order of binary operators", () => {
    expect(sh(`echo '"2026-03-14T02:10:07Z"' | jq 'fromdateiso8601'`)).toBe("1773454207");
    expect(sh(`echo 1773454207 | jq -r 'todate'`)).toBe("2026-03-14T02:10:07Z");
    expect(sh(`jq -n -c '[inputs.a]' two.json`)).toBe("[1,2]");
    expect(sh(`echo null | jq -c '[(1,2) + (10,20)]'`)).toBe("[11,12,21,22]");
    sh(`echo '{"a":false}' | jq -e .a`);
    expect(code()).toBe(1);
  });
});

describe("jq: errors as jq prints them", () => {
  it("a runtime error names the input position and carries on with the next input (exit 5)", () => {
    expect(sh(`echo '[1]' | jq .a`)).toBe('jq: error (at <stdin>:1): Cannot index array with string "a"');
    expect(code()).toBe(5);
    expect(sh(`echo '{"a":1} [2] {"a":3}' | jq .a`)).toBe('jq: error (at <stdin>:1): Cannot index array with string "a"\n1\n3'); // the bench prints stderr before stdout
    expect(code()).toBe(0); // main.c keeps the LAST input's status
    expect(sh(`echo '{"a":1} [2]' | jq .a`)).toBe('jq: error (at <stdin>:1): Cannot index array with string "a"\n1');
    expect(code()).toBe(5);
    expect(sh(`echo null | jq '.[]'`)).toBe("jq: error (at <stdin>:1): Cannot iterate over null (null)");
    // jv_dump_string_trunc into 15 bytes: up to 14 characters whole, else the first 11 and "..."
    expect(sh(`echo '"abcdefghijklmnop"' | jq '.[]'`)).toBe('jq: error (at <stdin>:1): Cannot iterate over string ("abcdefghij...)');
    expect(sh(`echo '"abcdefghijkl"' | jq '.[]'`)).toBe('jq: error (at <stdin>:1): Cannot iterate over string ("abcdefghijkl")');
    expect(sh(`echo '[1]' | jq '.abcdefghijklmnopqrstuvwxyz0123'`)).toBe("jq: error (at <stdin>:1): Cannot index array with string");
    expect(sh(`echo '[[1]]' | jq -r '.[] | @tsv, @csv' | head -2`)).toBe("1\n1");
    expect(sh(`echo '{"a":1}' | jq -r @tsv`)).toBe('jq: error (at <stdin>:1): object ({"a":1}) cannot be tsv-formatted, only array');
    expect(sh(`echo '"abc"' | jq tonumber`)).toBe("jq: error (at <stdin>:1): Invalid numeric literal at EOF at line 1, column 3 (while parsing 'abc')");
  });

  it("a compile error shows the program and exits 3", () => {
    // parser.y yyerror adds the quoting hint to every "unexpected"; locfile_locate prints the line and
    // pads it with as many spaces as the error's column (at end of input, the last token's).
    expect(sh(`echo 1 | jq '.a |'`)).toBe("jq: error: syntax error, unexpected end of file (Unix shell quoting issues?) at <top-level>, line 1:\n.a |   \njq: 1 compile error");
    expect(code()).toBe(3);
    expect(sh(`echo 1 | jq 'frobnicate(1)'`)).toBe("jq: error: frobnicate/1 is not defined at <top-level>, line 1:\nfrobnicate(1)\njq: 1 compile error");
    // bison names tokens by symbol (IDENT, FIELD, BINDING), quotes one-character tokens and leaves aliases bare
    expect(sh(`echo 1 | jq '.a 1'`)).toBe("jq: error: syntax error, unexpected LITERAL (Unix shell quoting issues?) at <top-level>, line 1:\n.a 1   \njq: 1 compile error");
    expect(sh(`echo '{"a":{"b":2}}' | jq '.a .b'`)).toBe("2"); // Term FIELD: a space between two field accesses is allowed
    expect(sh(`echo 1 | jq '.a ]'`)).toMatch(/^jq: error: syntax error, unexpected '\]' \(Unix shell quoting issues\?\) at <top-level>, line 1:/);
    expect(sh(`echo 1 | jq -n '@foo'`)).toBe("jq: error (at <unknown>): foo is not a valid format");
  });

  it("an input parse error, a missing file and a .gz file", () => {
    expect(sh(`jq -c .a bad.json`)).toBe("jq: parse error: Unfinished JSON term at EOF at line 2, column 5\n1");
    expect(code()).toBe(5);
    // jv_parse.c reports after the character that revealed the error: the newline that ends a bad
    // literal (line 2, column 0), the ']' that ends the second value
    expect(sh(`echo abc | jq .`)).toBe("jq: parse error: Invalid numeric literal at line 2, column 0");
    expect(sh(`echo '[1 2]' | jq .`)).toBe("jq: parse error: Expected separator between values at line 1, column 5");
    expect(sh(`echo '{"a":tru}' | jq .`)).toBe("jq: parse error: Invalid literal at line 1, column 9");
    expect(sh(`echo '[1,]' | jq .`)).toBe("jq: parse error: Expected another array element at line 1, column 4");
    expect(sh(`jq . nothere.json`)).toBe("jq: error: Could not open file nothere.json: No such file or directory");
    expect(code()).toBe(2);
    // jq stops at the first file it cannot open: earlier files are read, later ones are not
    expect(sh(`jq -c .a two.json nothere.json two.json`)).toBe("jq: error: Could not open file nothere.json: No such file or directory\n1\n2");
    expect(code()).toBe(2);
    expect(sh(`jq . ct.json.gz`)).toMatch(/^jq: error: ct\.json\.gz: gzip-compressed file, not read \(jq reads JSON text: zcat ct\.json\.gz \| jq \.\.\.\)$/);
    expect(sh(`zcat ct.json.gz | jq '.Records | length'`)).toBe("3");
    expect(sh(`jq`)).toMatch(/^Usage:\tjq \[OPTIONS\] FILTER/);
  });
});
