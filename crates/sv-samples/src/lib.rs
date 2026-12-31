//! Code that reads a secret of the vault, for the tab "Use in code": ten languages, REST and AWS SDK, fitted to the
//! type of the secret. Pure text work without I/O, so the browser can do it. The harness in examples/harness runs
//! every sample for real; docs/services.md section 3 is the contract.
use std::fmt;
pub use sv_types::{RotationDriver, SecretKind};

mod escape;
mod lang;
mod render;
#[cfg(test)]
mod tests;
mod tokens;

pub use tokens::{Token, TokenKind, tokens};

macro_rules! choices { ($(#[$m:meta])* $n:ident { $($(#[$v:meta])* $i:ident = $k:literal),* $(,)? }) => {
    $(#[$m])*
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
    pub enum $n { $($(#[$v])* $i),* }
    impl $n {
        pub const ALL: &'static [Self] = &[$(Self::$i),*];
        /// Stable name, for text keys, addresses and stored choices.
        pub const fn key(self) -> &'static str {
            match self { $(Self::$i => $k),* }
        }
        pub fn from_key(key: &str) -> Option<Self> {
            Self::ALL.iter().copied().find(|v| v.key() == key)
        }
    }
} }

choices!(Lang {
    /// .NET 8 and newer
    CSharp = "csharp",
    /// .NET Framework 4.8
    CSharpFramework = "csharp_framework",
    Java = "java",
    Python = "python",
    /// TypeScript on Node 22.18 or newer, which runs it without a build
    Node = "node",
    Go = "go",
    Php = "php",
    Rust = "rust",
    /// PowerShell 7
    PowerShell = "powershell",
    Bash = "bash",
});

impl Lang {
    /// The name on the tab. The same in every language of the UI.
    pub const fn label(self) -> &'static str {
        match self {
            Self::CSharp => "C# (.NET 8+)",
            Self::CSharpFramework => "C# (.NET Framework 4.8)",
            Self::Java => "Java",
            Self::Python => "Python",
            Self::Node => "TypeScript / Node",
            Self::Go => "Go",
            Self::Php => "PHP",
            Self::Rust => "Rust",
            Self::PowerShell => "PowerShell",
            Self::Bash => "Bash",
        }
    }
}

choices!(Way {
    Rest = "rest",
    /// The SDK of AWS for the language; for Bash the AWS CLI.
    Aws = "aws",
});

choices!(Engine {
    SqlServer = "sql_server",
    Postgres = "postgres",
    MySql = "mysql",
});

impl Engine {
    /// The engine of a service. None: it is not a database.
    pub const fn of(driver: RotationDriver) -> Option<Self> {
        match driver {
            RotationDriver::Mssql => Some(Self::SqlServer),
            RotationDriver::Postgres => Some(Self::Postgres),
            RotationDriver::Mysql => Some(Self::MySql),
            RotationDriver::ActiveDirectory | RotationDriver::Linux | RotationDriver::Webhook => {
                None
            }
        }
    }
}

choices!(
    /// What the reader must know beside the code. The UI has a text for each [Note::key].
    Note {
        /// SRV_ROLE_ID and SRV_SECRET_ID of the application are in the environment.
        MachineKeys = "note_machine_keys",
        /// AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY of the application are in the environment.
        AwsKeys = "note_aws_keys",
        /// The CA of the vault must be in the certificate store of the system.
        TrustSystem = "note_trust_system",
        /// SRV_CA_FILE is the path of the CA certificate of the vault.
        TrustFile = "note_trust_file",
        /// The CA of the vault must be in the truststore of Java (keytool, or -Djavax.net.ssl.trustStore).
        TrustJava = "note_trust_java",
        /// NODE_EXTRA_CA_CERTS is the path of the CA certificate of the vault.
        TrustNode = "note_trust_node",
        /// DB_HOST and DB_NAME are the address and the name of the database.
        DatabaseAddress = "note_database_address",
        /// The certificate of the database is checked too, against the same store as that of the vault.
        DatabaseTrust = "note_database_trust",
        /// PGSSLROOTCERT is the path of the CA certificate of the PostgreSQL server.
        DatabaseTrustPostgres = "note_database_trust_postgres",
        /// DB_CA_FILE is the path of the CA certificate of the MySQL server.
        DatabaseTrustFile = "note_database_trust_file",
        /// The certificate of SQL Server or MySQL is checked against the certificate store of the system.
        DatabaseTrustSystem = "note_database_trust_system",
        /// The connection string decides about encryption: it must ask for a checked certificate.
        ConnectionStringTls = "note_connection_string_tls",
        /// Stored in the form of ADO.NET: Server=...;Database=...;User ID=...;Password=...
        FormAdoNet = "note_form_ado_net",
        /// Stored in the form of JDBC: jdbc:...
        FormJdbc = "note_form_jdbc",
        /// Stored as an address: postgresql://..., mysql://..., sqlserver://...
        FormUrl = "note_form_url",
        /// Stored in the form of SQLAlchemy: mysql+pymysql://...
        FormSqlAlchemy = "note_form_sqlalchemy",
        /// Stored in the form of ODBC: Driver={ODBC Driver 18 for SQL Server};Server=...
        FormOdbc = "note_form_odbc",
        /// Stored in the form of the Go driver: user:password@tcp(host:3306)/database?tls=true
        FormGoMySql = "note_form_go_mysql",
        /// Stored in the form of PDO: pgsql:host=... or mysql:host=..., with user and password
        FormPdo = "note_form_pdo",
        /// API_URL is the address that the key is for. Some systems want another header than X-Api-Key.
        ApiAddress = "note_api_address",
        /// The user name for the SSH key is a field of the secret too.
        SshUser = "note_ssh_user",
        /// The key goes to the running ssh-agent, which forgets it after the time given.
        SshAgent = "note_ssh_agent",
        /// The value is kept for one minute and read again once after a refused sign-in: a rotation needs no restart.
        Rotation = "note_rotation",
        /// The caller asks for a fresh value once when a sign-in is refused.
        RotationFresh = "note_rotation_fresh",
        /// PHP keeps the value for the time of one request or worker only.
        PhpKeeps = "note_php_keeps",
        /// Needs Microsoft ODBC Driver 18 for SQL Server.
        OdbcDriver = "note_odbc_driver",
        /// Needs curl 8.3 or newer, and jq.
        NeedsCurlJq = "note_needs_curl_jq",
        /// Needs PowerShell 7.
        NeedsPowerShell7 = "note_needs_powershell_7",
        /// Needs PHP 8.4 or newer.
        NeedsPhp84 = "note_needs_php_84",
        /// The version is fixed: newer ones do not run on this framework.
        LastVersion = "note_last_version",
    }
);

/// What the sample is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request<'a> {
    pub lang: Lang,
    pub way: Way,
    pub kind: SecretKind,
    /// The system of an account or connection string, when it is a database.
    pub engine: Option<Engine>,
    /// The address of the vault, for example "https://vault.corp.example".
    pub origin: &'a str,
    pub name: &'a str,
    /// The names of the fields of the secret. Empty: the usual ones of the type.
    pub fields: &'a [&'a str],
    pub rotating: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sample {
    /// File name for the download.
    pub file: String,
    pub code: String,
    /// Commands that install the packages, or for Java the entries of the pom.xml. Empty: nothing to install.
    pub install: String,
    pub notes: Vec<Note>,
    /// Where the colours are, in order, without overlap. Text between them has no colour.
    pub tokens: Vec<Token>,
}

/// Why there is no sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Impossible {
    /// The origin is not "https://", a host and an optional port.
    Origin,
    /// Empty, or with characters or path segments that no secret can have.
    Name,
    /// The name of a field is empty or has characters that cannot be shown safely.
    FieldName,
    /// The secret has no field of this name, which its type needs.
    MissingField(&'static str),
    /// A type of secret that is never the account or connection string of a database.
    EngineDoesNotFit,
    /// The command line clients take a connection string only as an argument, which every user of the machine can read.
    ConnectionStringIsArgument,
    /// A binary value: the AWS SDKs return it apart, and it has no fields. REST returns it as Base64.
    BinaryValue,
}

impl Impossible {
    /// Stable name, for the text in the UI.
    pub const fn key(self) -> &'static str {
        match self {
            Self::Origin => "no_sample_origin",
            Self::Name => "no_sample_name",
            Self::FieldName => "no_sample_field_name",
            Self::MissingField(_) => "no_sample_missing_field",
            Self::EngineDoesNotFit => "no_sample_engine",
            Self::ConnectionStringIsArgument => "no_sample_connection_string_argument",
            Self::BinaryValue => "no_sample_binary_value",
        }
    }
}

impl fmt::Display for Impossible {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.key())
    }
}
impl std::error::Error for Impossible {}

/// The one field of a secret that an AWS client stored as plain text, and as bytes.
const PLAIN: &str = "SecretString";
const BINARY: &str = "SecretBinary";

/// What the code does with the values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    Account(Engine),
    ConnectionString(Engine),
    ApiKey,
    Certificate,
    SshKey,
    Fields,
}

impl Shape {
    fn needs(self) -> &'static [&'static str] {
        match self {
            Self::Account(_) => &["username", "password"],
            Self::ConnectionString(_) => &["connection_string"],
            Self::ApiKey => &["api_key"],
            Self::Certificate => &["certificate", "private_key"],
            Self::SshKey => &["private_key"],
            Self::Fields => &[],
        }
    }
}

/// A request whose parts are checked.
struct Plan<'a> {
    way: Way,
    shape: Shape,
    origin: &'a str,
    name: &'a str,
    fields: &'a [&'a str],
    rotating: bool,
    /// The AWS endpoint answers with the text itself, not with an object.
    plain: bool,
}

/// What a language makes of a plan.
struct Written {
    file: &'static str,
    code: String,
    install: String,
    notes: Vec<Note>,
}

/// The usual fields of a type, as in the form for a new secret.
pub const fn usual_fields(kind: SecretKind) -> &'static [&'static str] {
    match kind {
        SecretKind::Login | SecretKind::ServiceAccount => &["username", "password"],
        SecretKind::ConnectionString => &["connection_string"],
        SecretKind::ApiKey => &["api_key"],
        SecretKind::Certificate => &["certificate", "private_key"],
        SecretKind::SshKey => &["username", "private_key"],
        SecretKind::KeyValue => &["key"],
        SecretKind::Note => &["text"],
    }
}

/// The code for one secret. It holds no value, key or token: applications sign in with keys from their environment.
pub fn sample(r: &Request) -> Result<Sample, Impossible> {
    if !escape::good_origin(r.origin) {
        return Err(Impossible::Origin);
    }
    if !escape::good_name(r.name) {
        return Err(Impossible::Name);
    }
    if !r.fields.iter().all(|f| escape::good_text(f)) {
        return Err(Impossible::FieldName);
    }
    let fields = match r.fields {
        [] => usual_fields(r.kind),
        given => given,
    };
    let shape = match (r.kind, r.engine) {
        (SecretKind::Login | SecretKind::ServiceAccount, Some(e)) => Shape::Account(e),
        (SecretKind::ConnectionString, Some(e)) => Shape::ConnectionString(e),
        (_, Some(_)) => return Err(Impossible::EngineDoesNotFit),
        (SecretKind::ApiKey, None) => Shape::ApiKey,
        (SecretKind::Certificate, None) => Shape::Certificate,
        (SecretKind::SshKey, None) => Shape::SshKey,
        (_, None) => Shape::Fields,
    };
    if let Some(missing) = shape.needs().iter().find(|n| !fields.contains(n)) {
        return Err(Impossible::MissingField(missing));
    }
    if r.lang == Lang::Bash && matches!(shape, Shape::ConnectionString(_)) {
        return Err(Impossible::ConnectionStringIsArgument);
    }
    if r.way == Way::Aws && fields == [BINARY] {
        return Err(Impossible::BinaryValue);
    }
    let plan = Plan {
        way: r.way,
        shape,
        origin: r.origin.trim_end_matches('/'),
        name: r.name,
        fields,
        rotating: r.rotating,
        plain: r.way == Way::Aws && fields == [PLAIN],
    };
    let w = lang::write(r.lang, &plan);
    let mut notes = w.notes;
    if shape == Shape::SshKey && fields.contains(&"username") {
        notes.push(Note::SshUser);
    }
    if r.rotating {
        notes.push(match shape {
            Shape::Certificate | Shape::SshKey | Shape::Fields => Note::RotationFresh,
            _ => Note::Rotation,
        });
    }
    Ok(Sample {
        file: w.file.to_owned(),
        tokens: tokens::tokens(r.lang, &w.code),
        code: w.code,
        install: w.install,
        notes,
    })
}
