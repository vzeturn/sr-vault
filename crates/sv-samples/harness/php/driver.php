<?php
set_error_handler(fn($no, $text) => throw new ErrorException($text));
@db require __DIR__ . '/database.php';
@api require __DIR__ . '/api.php';
@cert require __DIR__ . '/certificate.php';
@ssh require __DIR__ . '/ssh_key.php';
@fields require __DIR__ . '/secret.php';

function show(mixed $value): void
{
@db     $lines = [$value->query(getenv('SQL'))->fetchColumn()];
@api     $lines = [$value[0] === 200 ? $value[1] : 'refused'];
@cert     openssl_x509_check_private_key($value[0], $value[1]) ?: throw new Exception('another key');
@cert     $lines = [openssl_x509_parse($value[0])['name']];
@ssh     $lines = [explode(' ', $value->getPublicKey()->toString('OpenSSH'))[1]];
@fields     $lines = array_map(fn($k) => "$k\t$value[$k]", array_keys($value));
    echo implode("\n", ['==', ...$lines]), "\n";
}
@rot function tell(string $what): void
@rot {
@rot     exec(getenv($what), $out, $code);
@rot     $code === 0 ?: exit(1);
@rot }

@db function sample() { return openConnection(); }
@api function sample() { return callApi(); }
@cert function sample(...$fresh) { return loadCertificate(...$fresh); }
@ssh function sample(...$fresh) { return loadKey(...$fresh); }
@fields function sample(...$fresh) { return readFields(...$fresh); }

show(sample());
@rot show(sample());
@rot tell('ROTATE');
@rot show(sample());
@rot,value show(sample(fresh: true));
@rot,signs tell('BREAK');
@rot,signs try {
@rot,signs     show(sample());
@rot,signs } catch (PDOException $e) {
@rot,signs     fwrite(STDERR, $e->getMessage());
@rot,signs     echo "==\nrefused\n";
@rot,signs }
