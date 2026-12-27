//! Texts of "Use in code": the page of one secret.
catalogue! {
    []
    title: "Dùng trong mã" | "Use in code";
    lead: "Mã này có địa chỉ của kho và tên bí mật, không bao giờ có giá trị. Khóa đăng nhập đọc từ biến môi trường." | "The code holds the address of the vault and the name of the secret, never a value. Credentials come from environment variables.";
    lang: "Ngôn ngữ lập trình" | "Programming language";
    way: "Cách gọi" | "Way";
    way_rest: "REST" | "REST";
    way_aws: "AWS SDK" | "AWS SDK";
    way_rest_text: "Đăng nhập lấy thẻ ngắn hạn, rồi đọc giá trị hiện tại." | "Sign in for a short token, then read the current value.";
    way_aws_text: "Mã đang dùng AWS Secrets Manager chỉ cần đổi địa chỉ máy chủ. Vùng (region) dùng để ký và không đổi kết quả." | "Code that uses AWS Secrets Manager only needs another endpoint address. The region is used for signing and does not change the result.";
    engine: "Cơ sở dữ liệu" | "Database";
    engine_none: "Không phải cơ sở dữ liệu" | "Not a database";
    install: "Cài đặt" | "Install";
    beside: "Lưu ý" | "Beside the code";
    code_label: "Mã mẫu" | "Sample code";

    note_machine_keys: "Đặt SRV_ROLE_ID và SRV_SECRET_ID của ứng dụng trong biến môi trường." | "Set SRV_ROLE_ID and SRV_SECRET_ID of the application in the environment.";
    note_aws_keys: "Đặt AWS_ACCESS_KEY_ID và AWS_SECRET_ACCESS_KEY của ứng dụng trong biến môi trường." | "Set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY of the application in the environment.";
    note_trust_system: "CA của kho phải có trong kho chứng chỉ của hệ điều hành." | "The CA of the vault must be in the certificate store of the system.";
    note_trust_file: "SRV_CA_FILE là đường dẫn đến chứng chỉ CA của kho." | "SRV_CA_FILE is the path of the CA certificate of the vault.";
    note_trust_java: "CA của kho phải có trong truststore của Java (keytool, hoặc -Djavax.net.ssl.trustStore)." | "The CA of the vault must be in the truststore of Java (keytool, or -Djavax.net.ssl.trustStore).";
    note_trust_node: "NODE_EXTRA_CA_CERTS là đường dẫn đến chứng chỉ CA của kho." | "NODE_EXTRA_CA_CERTS is the path of the CA certificate of the vault.";
    note_database_address: "DB_HOST và DB_NAME là địa chỉ và tên cơ sở dữ liệu." | "DB_HOST and DB_NAME are the address and the name of the database.";
    note_database_trust: "Chứng chỉ của cơ sở dữ liệu cũng được kiểm tra, theo cùng kho chứng chỉ với kho bí mật." | "The certificate of the database is checked too, against the same store as that of the vault.";
    note_database_trust_postgres: "PGSSLROOTCERT là đường dẫn đến chứng chỉ CA của máy chủ PostgreSQL." | "PGSSLROOTCERT is the path of the CA certificate of the PostgreSQL server.";
    note_database_trust_file: "DB_CA_FILE là đường dẫn đến chứng chỉ CA của máy chủ MySQL." | "DB_CA_FILE is the path of the CA certificate of the MySQL server.";
    note_database_trust_system: "Chứng chỉ của SQL Server hoặc MySQL được kiểm tra theo kho chứng chỉ của hệ điều hành." | "The certificate of SQL Server or MySQL is checked against the certificate store of the system.";
    note_connection_string_tls: "Chuỗi kết nối quyết định việc mã hóa: chuỗi phải yêu cầu kiểm tra chứng chỉ." | "The connection string decides about encryption: it must ask for a checked certificate.";
    note_form_ado_net: "Chuỗi được lưu theo dạng ADO.NET: Server=...;Database=...;User ID=...;Password=..." | "Stored in the form of ADO.NET: Server=...;Database=...;User ID=...;Password=...";
    note_form_jdbc: "Chuỗi được lưu theo dạng JDBC: jdbc:..." | "Stored in the form of JDBC: jdbc:...";
    note_form_url: "Chuỗi được lưu theo dạng địa chỉ: postgresql://..., mysql://..., sqlserver://..." | "Stored as an address: postgresql://..., mysql://..., sqlserver://...";
    note_form_sqlalchemy: "Chuỗi được lưu theo dạng SQLAlchemy: mysql+pymysql://..." | "Stored in the form of SQLAlchemy: mysql+pymysql://...";
    note_form_odbc: "Chuỗi được lưu theo dạng ODBC: Driver={ODBC Driver 18 for SQL Server};Server=..." | "Stored in the form of ODBC: Driver={ODBC Driver 18 for SQL Server};Server=...";
    note_form_go_mysql: "Chuỗi được lưu theo dạng của trình điều khiển Go: user:password@tcp(host:3306)/database?tls=true" | "Stored in the form of the Go driver: user:password@tcp(host:3306)/database?tls=true";
    note_form_pdo: "Chuỗi được lưu theo dạng PDO: pgsql:host=... hoặc mysql:host=..., kèm user và password" | "Stored in the form of PDO: pgsql:host=... or mysql:host=..., with user and password";
    note_api_address: "API_URL là địa chỉ mà khóa dùng cho. Một số hệ thống cần tiêu đề khác X-Api-Key." | "API_URL is the address that the key is for. Some systems want another header than X-Api-Key.";
    note_ssh_user: "Tên người dùng cho khóa SSH cũng là một trường của bí mật." | "The user name for the SSH key is a field of the secret too.";
    note_ssh_agent: "Khóa được đưa vào ssh-agent đang chạy; agent quên khóa sau thời hạn đã định." | "The key goes to the running ssh-agent, which forgets it after the time given.";
    note_rotation: "Giá trị được giữ một phút và được đọc lại một lần sau khi đăng nhập bị từ chối: đổi mật khẩu không cần khởi động lại." | "The value is kept for one minute and read again once after a refused sign-in: a rotation needs no restart.";
    note_rotation_fresh: "Khi đăng nhập bị từ chối, mã đọc lại giá trị mới một lần." | "The caller asks for a fresh value once when a sign-in is refused.";
    note_php_keeps: "PHP chỉ giữ giá trị trong một lượt yêu cầu hoặc một worker." | "PHP keeps the value for the time of one request or worker only.";
    note_odbc_driver: "Cần Microsoft ODBC Driver 18 for SQL Server." | "Needs Microsoft ODBC Driver 18 for SQL Server.";
    note_needs_curl_jq: "Cần curl 8.3 trở lên và jq." | "Needs curl 8.3 or newer, and jq.";
    note_needs_powershell_7: "Cần PowerShell 7." | "Needs PowerShell 7.";
    note_needs_php_84: "Cần PHP 8.4 trở lên." | "Needs PHP 8.4 or newer.";
    note_last_version: "Phiên bản được cố định: bản mới hơn không chạy trên nền này." | "The version is fixed: newer ones do not run on this framework.";

    no_sample_origin: "Địa chỉ máy chủ đã cài đặt không viết được vào mã. Hãy xem lại tên máy chủ trong cấu hình." | "The configured address of the server cannot be written into code. Check the server name in the configuration.";
    no_sample_name: "Tên bí mật có ký tự không viết được vào mã." | "The name of the secret has characters that cannot be written into code.";
    no_sample_field_name: "Một tên trường có ký tự không viết được vào mã." | "A field name has characters that cannot be written into code.";
    no_sample_missing_field: "Bí mật thiếu một trường mà loại này cần." | "The secret lacks a field that this type needs.";
    no_sample_engine: "Loại bí mật này không dùng để mở kết nối cơ sở dữ liệu. Hãy chọn \"Không phải cơ sở dữ liệu\"." | "This type of secret does not open a database connection. Choose \"Not a database\".";
    no_sample_connection_string_argument: "Bash chỉ nhận được chuỗi kết nối qua tham số dòng lệnh, nơi người khác thấy được. Hãy chọn ngôn ngữ khác." | "Bash could only take a connection string as a command line argument, which others can see. Choose another language.";
    no_sample_binary_value: "Giá trị nhị phân không đọc được theo cách này. Hãy dùng REST." | "A binary value cannot be read this way. Use REST.";
}
