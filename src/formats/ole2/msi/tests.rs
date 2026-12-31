use super::*;
use crate::output::{Errors, Values};

/// MSI stream-name mangling: pairs of name characters packed into one
/// code unit in U+3800..U+47FF, a lone one in U+4800..U+483F, and a table
/// stream prefixed with U+4840.
fn mangle(name: &str, table: bool) -> String {
    fn six(c: char) -> Option<u32> {
        Some(match c {
            '0'..='9' => c as u32 - '0' as u32,
            'A'..='Z' => c as u32 - 'A' as u32 + 10,
            'a'..='z' => c as u32 - 'a' as u32 + 36,
            '.' => 62,
            '_' => 63,
            _ => return None,
        })
    }
    let mut out = String::new();
    if table {
        out.push('\u{4840}');
    }
    let chars: Vec<char> = name.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match (six(chars[i]), chars.get(i + 1).copied().and_then(six)) {
            (Some(a), Some(b)) => {
                out.push(char::from_u32(0x3800 + a + (b << 6)).unwrap());
                i += 2;
            }
            (Some(a), None) => {
                out.push(char::from_u32(0x4800 + a).unwrap());
                i += 1;
            }
            (None, _) => {
                out.push(chars[i]);
                i += 1;
            }
        }
    }
    out
}

#[derive(Default)]
struct Pool(Vec<String>);

impl Pool {
    fn id(&mut self, s: &str) -> u16 {
        if let Some(i) = self.0.iter().position(|x| x == s) {
            return i as u16 + 1;
        }
        self.0.push(s.to_string());
        self.0.len() as u16
    }
    fn streams(&self) -> (Vec<u8>, Vec<u8>) {
        let mut pool = 1252u32.to_le_bytes().to_vec();
        let mut data = Vec::new();
        for s in &self.0 {
            pool.extend((s.len() as u16).to_le_bytes());
            pool.extend(1u16.to_le_bytes());
            data.extend(s.as_bytes());
        }
        (pool, data)
    }
}

enum Cell<'a> {
    S(&'a str),
    I2(i16),
    I4(i32),
    Null2,
    Stream,
}

const STR: i16 = 0x0D48;
const STR_NULL: i16 = 0x1DFF;
const I2: i16 = 0x0502;
const I4: i16 = 0x0104;
const BIN: i16 = 0x1900;

struct Table<'a> {
    name: &'a str,
    columns: &'a [(&'a str, i16)],
    rows: Vec<Vec<Cell<'a>>>,
}

fn build_msi(tables: &[Table<'_>], extra_streams: &[(&str, &[u8])]) -> Vec<u8> {
    let mut pool = Pool::default();
    let mut streams: Vec<(String, Vec<u8>)> = Vec::new();
    let mut tables_stream = Vec::new();
    let mut col_table = Vec::new();
    let mut col_number = Vec::new();
    let mut col_name = Vec::new();
    let mut col_type = Vec::new();
    for table in tables {
        tables_stream.extend(pool.id(table.name).to_le_bytes());
        for (n, (name, ty)) in table.columns.iter().enumerate() {
            col_table.extend(pool.id(table.name).to_le_bytes());
            col_number.extend(((n as i32 + 1 + 0x8000) as u16).to_le_bytes());
            col_name.extend(pool.id(name).to_le_bytes());
            col_type.extend(((i32::from(*ty) + 0x8000) as u16).to_le_bytes());
        }
        let mut body = Vec::new();
        for c in 0..table.columns.len() {
            for row in &table.rows {
                match &row[c] {
                    Cell::S(s) => body.extend(pool.id(s).to_le_bytes()),
                    Cell::I2(v) => body.extend(((i32::from(*v) + 0x8000) as u16).to_le_bytes()),
                    Cell::I4(v) => body.extend(((*v as u32) ^ 0x8000_0000).to_le_bytes()),
                    Cell::Null2 => body.extend(0u16.to_le_bytes()),
                    Cell::Stream => body.extend(1u16.to_le_bytes()),
                }
            }
        }
        streams.push((mangle(table.name, true), body));
    }
    let mut columns = col_table;
    columns.extend(col_number);
    columns.extend(col_name);
    columns.extend(col_type);
    let (sp, sd) = pool.streams();
    streams.push((mangle("_StringPool", true), sp));
    streams.push((mangle("_StringData", true), sd));
    streams.push((mangle("_Tables", true), tables_stream));
    streams.push((mangle("_Columns", true), columns));
    for (name, body) in extra_streams {
        streams.push((mangle(name, false), body.to_vec()));
    }

    use std::io::{Cursor, Write};
    let mut buf = Cursor::new(Vec::<u8>::new());
    {
        let mut cfb = cfb::CompoundFile::create(&mut buf).unwrap();
        for (name, body) in &streams {
            let mut s = cfb.create_stream(format!("/{name}")).unwrap();
            s.write_all(body).unwrap();
        }
    }
    buf.into_inner()
}

fn sample() -> Vec<u8> {
    build_msi(
        &[
            Table {
                name: "CustomAction",
                columns: &[
                    ("Action", STR),
                    ("Type", I2),
                    ("Source", STR_NULL),
                    ("Target", STR_NULL),
                ],
                rows: vec![
                    vec![
                        Cell::S("RunSfx"),
                        Cell::I2(3090),
                        Cell::S("filA1B2C3"),
                        Cell::S("-pSecret -s"),
                    ],
                    vec![
                        Cell::S("AI_Script"),
                        Cell::I2(6),
                        Cell::S("aicustact"),
                        Cell::S("Main"),
                    ],
                ],
            },
            Table {
                name: "File",
                columns: &[
                    ("File", STR),
                    ("Component_", STR),
                    ("FileName", STR),
                    ("FileSize", I4),
                    ("Version", STR_NULL),
                    ("Language", STR_NULL),
                    ("Attributes", I2),
                    ("Sequence", I2),
                ],
                rows: vec![vec![
                    Cell::S("filA1B2C3"),
                    Cell::S("MainComp"),
                    Cell::S("SETUP~1.EXE|setup_rar.exe"),
                    Cell::I4(123_456),
                    Cell::Null2,
                    Cell::Null2,
                    Cell::I2(512),
                    Cell::I2(1),
                ]],
            },
            Table {
                name: "Property",
                columns: &[("Property", STR), ("Value", STR)],
                rows: vec![vec![Cell::S("ProductName"), Cell::S("Totally Legit")]],
            },
            Table {
                name: "Binary",
                columns: &[("Name", STR), ("Data", BIN)],
                rows: vec![vec![Cell::S("aicustact"), Cell::Null2]],
            },
            Table {
                name: "InstallExecuteSequence",
                columns: &[("Action", STR), ("Condition", STR_NULL), ("Sequence", I2)],
                rows: vec![vec![
                    Cell::S("RunSfx"),
                    Cell::S("NOT Installed"),
                    Cell::I2(6600),
                ]],
            },
        ],
        &[("Binary.aicustact", b"MZ\x90\0")],
    )
}

fn run(bytes: &[u8]) -> Values {
    let mut comp = cfb::CompoundFile::open(std::io::Cursor::new(bytes)).unwrap();
    let mut values = Values::new();
    extract(&mut comp, &mut values, &mut Errors::new());
    values
}

#[test]
fn stream_names_demangle() {
    assert_eq!(demangle(&mangle("_StringPool", true)), "!_StringPool");
    assert_eq!(
        demangle(&mangle("Binary.aicustact", false)),
        "Binary.aicustact"
    );
    assert_eq!(
        demangle("\u{5}SummaryInformation"),
        "\u{5}SummaryInformation"
    );
}

#[test]
fn tables_become_structured_values() {
    let v = run(&sample());
    let ca = v.get("msi.custom_actions").expect("custom actions");
    assert_eq!(ca[0]["action"], "RunSfx");
    assert_eq!(ca[0]["type"], 3090);
    assert_eq!(ca[0]["kind"], "exe-installed-file");
    assert_eq!(ca[0]["source"], "filA1B2C3");
    assert_eq!(ca[0]["source_name"], "setup_rar.exe");
    assert_eq!(ca[0]["target"], "-pSecret -s");
    assert_eq!(
        ca[0]["flags"],
        serde_json::json!(["deferred", "no_impersonate"])
    );
    assert_eq!(ca[1]["kind"], "vbscript-binary");

    let files = v.get("msi.files").expect("files");
    assert_eq!(files[0]["key"], "filA1B2C3");
    assert_eq!(files[0]["name"], "setup_rar.exe");
    assert_eq!(files[0]["short_name"], "SETUP~1.EXE");
    assert_eq!(files[0]["size"], 123_456);
    assert_eq!(files[0]["component"], "MainComp");

    assert_eq!(
        v.get("msi.properties").unwrap()["ProductName"],
        "Totally Legit"
    );
    assert_eq!(
        v.get("msi.binaries").unwrap(),
        &serde_json::json!(["aicustact"])
    );
    let seq = v.get("msi.install_execute_sequence").unwrap();
    assert_eq!(seq[0]["action"], "RunSfx");
    assert_eq!(seq[0]["condition"], "NOT Installed");
    assert_eq!(seq[0]["sequence"], 6600);
    let tables = v.get("msi.tables").unwrap().as_array().unwrap();
    assert!(tables.iter().any(|t| t == "CustomAction"));
    let streams = v.get("msi.streams").unwrap().as_array().unwrap();
    assert!(
        streams.iter().any(|s| s == "Binary.aicustact"),
        "{streams:?}"
    );
}

/// The full open path reaches the MSI layer.
#[test]
fn open_emits_msi_values() {
    let bytes = sample();
    let parsed = crate::OpenOptions::new()
        .path(std::path::Path::new("x.msi"))
        .open(&bytes);
    assert!(parsed.values().get("msi.custom_actions").is_some());
}

#[test]
fn package_signature_publishes_signer_time_without_package_verification() {
    let cms = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/chains/countersig-outer.der"
    ));
    let unsigned = run(&build_msi(&[], &[]));
    assert!(unsigned.get("msi.signatures").is_none());
    let signed = run(&build_msi(&[], &[("\x05DigitalSignature", cms)]));
    let signature = &signed.get("msi.signatures").unwrap()[0];
    assert!(signature["subject"].is_string());
    assert!(signature["signing_time"].is_string());
    assert_eq!(signature["signing_time_source"], "signer");
    assert_eq!(signature.get("verified"), Some(&JsonValue::Null));
}

#[test]
fn database_exports_standard_and_custom_tables() {
    let value = run(&build_msi(
        &[
            Table {
                name: "ServiceInstall",
                columns: &[
                    ("ServiceInstall", STR | COL_KEY as i16),
                    ("Name", STR),
                    ("StartType", I4),
                    ("StartName", STR_NULL),
                ],
                rows: vec![
                    vec![
                        Cell::S("Auto"),
                        Cell::S("[SERVICE_NAME]"),
                        Cell::I4(2),
                        Cell::Null2,
                    ],
                    vec![
                        Cell::S("Manual"),
                        Cell::S("Monitor"),
                        Cell::I4(3),
                        Cell::S("NT AUTHORITY\\LocalService"),
                    ],
                ],
            },
            Table {
                name: "ServiceConfig",
                columns: &[
                    ("ServiceName", STR | COL_KEY as i16),
                    ("FirstFailureActionType", STR),
                    ("RestartServiceDelayInSeconds", I4),
                ],
                rows: vec![vec![
                    Cell::S("[SERVICE_NAME]"),
                    Cell::S("restart"),
                    Cell::I4(0),
                ]],
            },
            Table {
                name: "MsiServiceConfigFailureActions",
                columns: &[("Name", STR), ("Actions", STR), ("DelayActions", STR)],
                rows: vec![vec![
                    Cell::S("Monitor"),
                    Cell::S("1[~]1[~]0"),
                    Cell::S("1000[~]2500[~]0"),
                ]],
            },
            Table {
                name: "VendorTable",
                columns: &[
                    ("Name", STR | COL_KEY as i16),
                    ("Index", I2 | COL_KEY as i16),
                    ("Payload", BIN),
                ],
                rows: vec![vec![Cell::S("Agent"), Cell::I2(4), Cell::Stream]],
            },
            Table {
                name: "EmptyTable",
                columns: &[("Name", STR)],
                rows: Vec::new(),
            },
        ],
        &[("VendorTable.Agent.4", b"binary")],
    ));
    let database = value.get("msi.database").unwrap();
    assert_eq!(database["codepage"], 1252);
    assert_eq!(database["string_reference_width"], 2);
    assert_eq!(database["streams"]["VendorTable.Agent.4"], 6);
    let tables = &database["tables"];
    assert_eq!(tables["ServiceInstall"]["row_count"], 2);
    assert_eq!(tables["ServiceInstall"]["columns"][0]["primary_key"], true);
    assert_eq!(
        tables["ServiceInstall"]["rows"][0]["Name"],
        "[SERVICE_NAME]"
    );
    assert_eq!(tables["ServiceInstall"]["rows"][0]["StartType"], 2);
    assert_eq!(
        tables["ServiceInstall"]["rows"][0].get("StartName"),
        Some(&JsonValue::Null)
    );
    assert_eq!(tables["ServiceInstall"]["rows"][1]["StartType"], 3);
    assert_eq!(
        tables["ServiceInstall"]["rows"][1]["StartName"],
        "NT AUTHORITY\\LocalService"
    );
    assert_eq!(
        tables["ServiceConfig"]["rows"][0]["FirstFailureActionType"],
        "restart"
    );
    assert_eq!(
        tables["ServiceConfig"]["rows"][0]["RestartServiceDelayInSeconds"],
        0
    );
    assert_eq!(
        tables["MsiServiceConfigFailureActions"]["rows"][0]["Actions"],
        "1[~]1[~]0"
    );
    assert_eq!(
        tables["VendorTable"]["rows"][0]["Payload"],
        json!({ "stream": "VendorTable.Agent.4", "size": 6 })
    );
    assert_eq!(tables["EmptyTable"]["row_count"], 0);
    assert_eq!(tables["EmptyTable"]["rows"], json!([]));
}

#[test]
fn database_retains_schema_and_total_when_rows_are_capped() {
    let db = Database {
        strings: &[],
        long_refs: false,
    };
    let body = [0x01, 0x80, 0x02, 0x80];
    let columns = [(1, "Number", i32::from(I2))];
    let result = db.table_values(
        "Custom",
        &columns,
        Some(&body),
        &HashMap::new(),
        &mut DatabaseBudget {
            cells: 1,
            text: MAX_DATABASE_TEXT,
        },
        &mut Limits::default(),
    );
    assert_eq!(result["row_count"], 2);
    assert_eq!(result["rows"], json!([{ "Number": 1 }]));
    assert_eq!(result["columns"][0]["kind"], "int16");
}

#[test]
fn truncated_tables_do_not_panic() {
    let bytes = sample();
    let mut comp = cfb::CompoundFile::open(std::io::Cursor::new(bytes)).unwrap();
    // A string pool claiming a long string with no data behind it.
    let pool = mangle("_StringPool", true);
    {
        use std::io::Write;
        let mut s = comp.create_stream(format!("/{pool}")).unwrap();
        s.write_all(&[0xE4, 0x04, 0, 0x80, 0, 0, 0xFF, 0xFF])
            .unwrap();
    }
    let mut values = Values::new();
    extract(&mut comp, &mut values, &mut Errors::new());
}

/// A `Wide` table whose cells all name one long string is decoded without a
/// copy per cell, up to a shared text budget whose end is reported.
#[test]
fn cell_text_is_bounded_across_tables() {
    let long = "A".repeat(60_000);
    let rows = MAX_TEXT / long.len() + 10;
    let v = run(&build_msi(
        &[Table {
            name: "CustomAction",
            columns: &[("Action", STR), ("Type", I2), ("Target", STR)],
            rows: (0..rows)
                .map(|_| vec![Cell::S("a"), Cell::I2(50), Cell::S(&long)])
                .collect(),
        }],
        &[],
    ));
    let actions = v.get("msi.custom_actions").unwrap().as_array().unwrap();
    assert!(actions.len() < rows);
    // A cell itself is whole: past 4,096 bytes a command would lose its end.
    assert_eq!(actions[0]["target"], long.as_str());
    let limits = v.get("msi.limits").unwrap();
    assert_eq!(limits[0]["stage"], "text-cap");
}

/// The tables are found however many streams come before them, and a listing
/// cut short says so.
#[test]
fn a_run_of_streams_does_not_hide_the_tables() {
    let table = Table {
        name: "Property",
        columns: &[("Property", STR), ("Value", STR)],
        rows: vec![vec![Cell::S("ProductName"), Cell::S("Real")]],
    };
    let names: Vec<String> = (0..super::super::MAX_STREAMS + 8)
        .map(|i| char::from_u32(0x5000 + i as u32).unwrap().to_string())
        .collect();
    let extra: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b""[..])).collect();
    let v = run(&build_msi(&[table], &extra));
    assert_eq!(v.get("msi.properties").unwrap()["ProductName"], "Real");
    assert_eq!(
        v.get("msi.streams").unwrap().as_array().unwrap().len(),
        MAX_STREAMS
    );
    assert_eq!(v.get("msi.limits").unwrap()[0]["stage"], "stream-list-cap");
    assert!(run(&sample()).get("msi.limits").is_none());
}
