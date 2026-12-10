package inventory

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInventoryV15EnterpriseParsersAndAntiFP(t *testing.T) {
	dir := t.TempDir()

	// 1. Java JPA @Entity + @Table + @Column + @Transient + Record + Infra Controller (must skip)
	javaEntity := `package br.com.clinica.model;
import jakarta.persistence.*;

@Entity
@Table(name = "pacientes_clinica")
public class Paciente {
    @Id
    private Long id;

    @Column(name = "cpf_titular")
    private String documento;

    private String diagnostico;

    @Transient
    private String senhaTemporaria;

    private static final String DEFAULT_CPF = "ignored";

    public String getFormatted() {
        String cpf = "local-var-ignored";
        return cpf;
    }
}

public record PacienteDto(String nomeCompleto, String email) {}
`
	javaController := `package br.com.clinica.web;
import org.springframework.web.bind.annotation.*;

@RestController
public class PacienteController {
    private String cpf;
    private String senha;
}
`

	// 2. Kotlin JPA + data class
	kotlinModel := `package br.com.clinica.model
import jakarta.persistence.*

@Entity
@Table(name = "kt_pacientes")
data class KtPaciente(
    @Column(name = "cns_cartao")
    val cartao: String,
    val dataNascimento: String,
    @Transient
    val senhaTemp: String
)
`

	// 3. C# EF Core POCO + [Table] + [Column] + [NotMapped] + Record + Controller/DbContext (must skip)
	csharpModel := `using System.ComponentModel.DataAnnotations.Schema;

namespace Clinica.Models
{
    [Table("clientes_ef")]
    public class Cliente
    {
        public int Id { get; set; }

        [Column("cpf_cliente")]
        public string Doc { get; set; }

        public string Email { get; set; }

        [NotMapped]
        public string Senha { get; set; }

        public string GetResumo()
        {
            var telefone = "local-ignored";
            return telefone;
        }
    }

    public record TitularDto(string NomeCompleto, string Telefone);

    public class ClienteController : ControllerBase
    {
        public string Cpf { get; set; }
    }

    public class AppDbContext : DbContext
    {
        public string Password { get; set; }
    }
}
`

	// 4. PHP Laravel Eloquent + Migration + Doctrine + Blade tracker
	phpEloquent := `<?php
namespace App\Models;
use Illuminate\Database\Eloquent\Model;

class Usuario extends Model
{
    protected $table = 'usuarios_laravel';

    protected $fillable = [
        'cpf',
        'nome_completo',
        'email',
    ];

    protected $hidden = [
        'password',
    ];

    protected $casts = [
        'data_nascimento' => 'date',
    ];
}
`
	phpMigration := `<?php
use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;

Schema::create('prontuarios', function (Blueprint $table) {
    $table->id();
    $table->string('cpf', 14);
    $table->text('diagnostico');
    $table->index('cpf');
});
`
	phpDoctrine := `<?php
use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity]
#[ORM\Table(name: 'associados_doctrine')]
class Associado
{
    #[ORM\Column(name: 'cns_sus', type: 'string')]
    private string $documento;

    #[ORM\Column(type: 'string')]
    private string $telefone;
}
`
	phpBlade := `<!doctype html>
<html>
<head>
  <script async src="https://www.googletagmanager.com/gtag/js?id=G-ABC123"></script>
</head>
<body><h1>Portal</h1></body>
</html>
`

	// 5. COBOL Copybook (.cpy) + COBOL Full Program (.cbl with PROCEDURE DIVISION)
	cobolCopybook := `      * COPYBOOK DE CLIENTES - COMENTARIO IGNORADO CPF
       01  CLI-REGISTRO.
           05  CLI-CPF                 PIC 9(11).
           05  WS-NOME-COMPLETO        PIC X(80).
           05  CLI-EMAIL               PIC X(60).
           05  PAC-CARTAO-SUS          PIC 9(15).
           05  FILLER                  PIC X(20).
           88  CLI-ATIVO               VALUE 'S'.
`
	cobolProgram := `       IDENTIFICATION DIVISION.
       PROGRAM-ID. PROGCLI.
       DATA DIVISION.
       WORKING-STORAGE SECTION.
       01  WS-TITULAR.
           05  WS-DATA-NASCIMENTO      PIC 9(08).
           05  WS-SALARIO              PIC S9(9)V99 COMP-3.
       PROCEDURE DIVISION.
           05  FAKE-CPF                PIC 9(11).
           STOP RUN.
`

	// 6. Test files that must be excluded when IncludeTests == false
	javaTest := `package br.com.clinica;
import jakarta.persistence.Entity;
@Entity
public class FakePacienteTest {
    private String cpf;
}
`

	files := map[string]string{
		"Paciente.java":           javaEntity,
		"PacienteController.java": javaController,
		"PacienteTest.java":       javaTest,
		"KtPaciente.kt":           kotlinModel,
		"Cliente.cs":              csharpModel,
		"Usuario.php":             phpEloquent,
		"2026_create_table.php":   phpMigration,
		"Associado.php":           phpDoctrine,
		"layout.blade.php":        phpBlade,
		"CLIENTES.cpy":            cobolCopybook,
		"PROGCLI.cbl":             cobolProgram,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	rep, err := Scan(dir, Options{MinRisk: RiskLow})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	hasField := func(source, entity, field string) bool {
		for _, f := range rep.Fields {
			if f.Source == source && f.Entity == entity && f.Field == field {
				return true
			}
		}
		return false
	}

	// Java checks
	if !hasField("java-jpa", "pacientes_clinica", "cpf_titular") {
		t.Errorf("expected Java @Column cpf_titular in pacientes_clinica; got %+v", rep.Fields)
	}
	if !hasField("java-jpa", "pacientes_clinica", "diagnostico") {
		t.Errorf("expected Java diagnostico in pacientes_clinica")
	}
	if !hasField("java-jpa", "PacienteDto", "nomeCompleto") || !hasField("java-jpa", "PacienteDto", "email") {
		t.Errorf("expected Java record PacienteDto fields")
	}
	// Java Anti-FP
	for _, f := range rep.Fields {
		if f.Entity == "PacienteController" {
			t.Errorf("FP: Java @RestController should be skipped, got %+v", f)
		}
		if f.Entity == "FakePacienteTest" {
			t.Errorf("FP: Java *Test.java should be skipped, got %+v", f)
		}
		if f.Entity == "pacientes_clinica" && (f.Field == "senhaTemporaria" || f.Field == "DEFAULT_CPF" || f.Field == "cpf") {
			t.Errorf("FP: @Transient/static/local Java field should be skipped, got %+v", f)
		}
	}

	// Kotlin checks
	if !hasField("kotlin-jpa", "kt_pacientes", "cns_cartao") || !hasField("kotlin-jpa", "kt_pacientes", "dataNascimento") {
		t.Errorf("expected Kotlin JPA fields in kt_pacientes; got %+v", rep.Fields)
	}
	if hasField("kotlin-jpa", "kt_pacientes", "senhaTemp") {
		t.Errorf("FP: Kotlin @Transient field senhaTemp should be skipped")
	}

	// C# EF Core checks
	if !hasField("csharp-efcore", "clientes_ef", "cpf_cliente") || !hasField("csharp-efcore", "clientes_ef", "Email") {
		t.Errorf("expected C# EF Core fields in clientes_ef; got %+v", rep.Fields)
	}
	if !hasField("csharp-efcore", "TitularDto", "NomeCompleto") || !hasField("csharp-efcore", "TitularDto", "Telefone") {
		t.Errorf("expected C# record TitularDto fields")
	}
	for _, f := range rep.Fields {
		if f.Entity == "ClienteController" || f.Entity == "AppDbContext" {
			t.Errorf("FP: C# infra class %s should be skipped, got %+v", f.Entity, f)
		}
		if f.Entity == "clientes_ef" && (f.Field == "Senha" || f.Field == "telefone") {
			t.Errorf("FP: C# [NotMapped]/local var should be skipped, got %+v", f)
		}
	}

	// PHP Laravel + Migration + Doctrine + Blade tracker checks
	if !hasField("php-laravel", "usuarios_laravel", "cpf") ||
		!hasField("php-laravel", "usuarios_laravel", "nome_completo") ||
		!hasField("php-laravel", "usuarios_laravel", "password") ||
		!hasField("php-laravel", "usuarios_laravel", "data_nascimento") {
		t.Errorf("expected PHP Laravel Eloquent fields in usuarios_laravel; got %+v", rep.Fields)
	}
	if !hasField("php-laravel", "prontuarios", "cpf") || !hasField("php-laravel", "prontuarios", "diagnostico") {
		t.Errorf("expected PHP Laravel Schema::create fields in prontuarios; got %+v", rep.Fields)
	}
	if !hasField("php-doctrine", "associados_doctrine", "cns_sus") || !hasField("php-doctrine", "associados_doctrine", "telefone") {
		t.Errorf("expected PHP Doctrine fields in associados_doctrine; got %+v", rep.Fields)
	}

	foundBladeGA := false
	for _, tr := range rep.Trackers {
		if tr.File == "layout.blade.php" && tr.Provider == "Google Analytics (GA4 / gtag)" {
			foundBladeGA = true
		}
	}
	if !foundBladeGA {
		t.Errorf("expected Google Analytics tracker in layout.blade.php; got %+v", rep.Trackers)
	}

	// COBOL Copybook & DATA DIVISION checks
	foundCobolCPF := false
	foundCobolNome := false
	foundCobolSUS := false
	foundCobolNasc := false
	for _, f := range rep.Fields {
		if f.Source == "cobol-copybook" {
			switch {
			case f.Entity == "CLI-REGISTRO" && (f.Field == "CLI-CPF" || f.Field == "cpf"):
				foundCobolCPF = true
			case f.Entity == "CLI-REGISTRO" && (f.Field == "WS-NOME-COMPLETO" || f.Field == "nome_completo"):
				foundCobolNome = true
			case f.Entity == "CLI-REGISTRO" && (f.Field == "PAC-CARTAO-SUS" || f.Field == "cartao_sus"):
				foundCobolSUS = true
			case f.Entity == "WS-TITULAR" && (f.Field == "WS-DATA-NASCIMENTO" || f.Field == "data_nascimento"):
				foundCobolNasc = true
			case f.Field == "FAKE-CPF" || f.Field == "cpf" && f.Entity == "WS-TITULAR":
				t.Errorf("FP: COBOL PROCEDURE DIVISION line should not be parsed, got %+v", f)
			}
		}
	}
	if !foundCobolCPF || !foundCobolNome || !foundCobolSUS || !foundCobolNasc {
		t.Errorf("missing expected COBOL fields (cpf=%v nome=%v sus=%v nasc=%v); all fields: %+v",
			foundCobolCPF, foundCobolNome, foundCobolSUS, foundCobolNasc, rep.Fields)
	}
}

func TestInventoryV15AuditRegressions(t *testing.T) {
	dir := t.TempDir()

	// 1. Java Audit.java / Deposit.java must NOT be skipped by IT.java test suffix;
	// Allman braces, multiline @Table/@Column/@Transient, field init with '(', annotated records, nested record inside @RestController
	auditJava := `package br.com.fin;
import jakarta.persistence.*;

@RestController
public interface ApiMarker {}

@RestController
public class HiddenController {
    private record InnerReq(String cpf, String password) {}
}

@Entity
@Table(
    name = "auditoria_pagamentos"
)
public class Audit
    extends BaseEntity
    implements Serializable
{
    @Column(
        name = "cpf_pagador"
    )
    private String doc;

    private BigDecimal salario = new BigDecimal("0");

    @Transient
    @JsonProperty(
        value = "temp"
    )
    private String senha;
}

public record AnnotatedRecord(@NotNull String cpf, @Email(message = "invalid") String email, @Size(max = 20) String telefone) {}
`

	// 2. Kotlin @field:Column, @field:Transient, inline @NotBlank, multi-param line, Allman class, nested data class in @RestController
	ktReg := `package br.com.fin
import jakarta.persistence.*

@RestController
class MyCtrl {
    data class InnerPayload(val cpf: String)
}

@Entity
data class KtReg(
    @field:Column(name = "cpf_titular")
    val doc: String,
    @field:Transient
    val senha: String,
    @NotBlank val email: String,
    val telefone: String, val cep: String
)

@Entity
class AllmanKt
{
    val diagnostico: String = ""
}
`

	// 3. C# EmptyMarker {}, verbatim string @"C:\", multiline property, C# 12 primary ctor, static class BOL, SmtpSettings FP, nested record in ControllerBase
	csReg := `namespace Demo
{
    public class EmptyMarker {}

    static class AuthExt { public string Password { get; set; } }

    public class SmtpSettings { public string Password { get; set; } }

    public class MyApi
        : ControllerBase
    {
        private record Req(string Cpf);
        public string Email { get; set; }
    }

    public class RealCliente
    {
        public string Check()
        {
            if (x == @"C:\") { return "ok"; }
            var sql = @"
              /* not a comment
            ";
            return sql;
        }

        public string Cpf
        {
            get => _cpf;
            set => _cpf = value;
        }
    }

    public class PrimaryCliente(string email, string telefone) { }

    public class Client { public string Email { get; set; } }

    public class PaymentApiClient { public string Password { get; set; } }

    public record AnnotatedCsDto([property: JsonPropertyName("cpf")] string Cpf, [StringLength(100)] string Email);
}
`

	// 4. PHP: // #[ORM\Entity] FP, untyped legacy Doctrine PHPDoc, inline #[ORM\Column], $table after $fillable, array(), empty class {}, Allman Schema::create + after()
	phpReg := `<?php
// #[ORM\Entity]
class NotAnEntityController { private string $password; }

/**
 * @ORM\Entity
 * @ORM\Table(name="legado_clientes")
 */
class LegacyAssociado
{
    /** @ORM\Column(name="cpf_legado", type="string") */
    private $doc;

    #[ORM\Column(name: 'telefone_contato')] private string $tel;

    private string $unrelated;
}

class EmptyModel extends Model
{}

class ReorderedUser extends Model
{
    protected $fillable = array('cpf', 'email');
    protected $table = 'usuarios_real';
}

Schema::create('allman_mig', function (Blueprint $table)
{
    $table->after('cpf', function (Blueprint $t) {
        $t->string('diagnostico');
    });
});
`

	// 5. COBOL: anti-FP guard tokens (IS-EMAIL, HAS-CPF, SSH-FINGERPRINT, AWS-RG), free-format indented 05, 01 elementary PIC, multiline PIC, 77 after ignored 01
	cobolReg := `      * Fixed-format anti-FP + multiline PIC + 77 reset
       01  REC-IGN. *> lgpd-lint:ignore
           05  IGNORED-CPF             PIC 9(11).
       77  WS-SENHA                    PIC X(20).
       01  WS-CPF-ELEM                 PIC 9(11).
       01  ANTI-FP-REC.
           05  IS-EMAIL                PIC X(01).
           05  HAS-CPF                 PIC X(01).
           05  SSH-FINGERPRINT         PIC X(64).
           05  TLS-FINGERPRINT         PIC X(64).
           05  AWS-RG                  PIC X(40).
           05  WS-DATA-NASCIMENTO
               PIC 9(08).
`
	cobolFree := `DATA DIVISION.
WORKING-STORAGE SECTION.
   05 LK-CPF PIC X(11).
`

	// 6. Server-side template comments MUST NOT emit tracker FPs; '<!--' in PHP string must NOT blind file
	bladeTpl := `{{-- <script src="https://static.hotjar.com/c/hotjar-123.js"></script> --}}
<?php
# gtag('event', 'purchase');
$marker = '<!--';
?>
<script async src="https://www.googletagmanager.com/gtag/js?id=G-LIVE123"></script>
`
	razorTpl := `@* <script src="https://connect.facebook.net/en_US/fbevents.js"></script> *@
<p>Clean Razor</p>
`
	erbTpl := `<%# <script src="https://static.hotjar.com/c/hotjar-123.js"></script> %>
<p>Clean ERB</p>
`

	// 7. Enterprise test dirs that must be skipped
	if err := os.MkdirAll(filepath.Join(dir, "tests", "Fixtures"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "MyApp.Tests", "Fixtures"), 0o700); err != nil {
		t.Fatal(err)
	}

	files := map[string]string{
		"Audit.java":                     auditJava,
		"KtReg.kt":                       ktReg,
		"CsReg.cs":                       csReg,
		"PhpReg.php":                     phpReg,
		"COBOLREG.cpy":                   cobolReg,
		"FREE.cbl":                       cobolFree,
		"view.blade.php":                 bladeTpl,
		"Index.cshtml":                   razorTpl,
		"show.erb":                       erbTpl,
		"tests/Fixtures/Fake.php":        `<?php class Fake extends Model { protected $fillable = ['cpf']; }`,
		"MyApp.Tests/Fixtures/FakeCs.cs": `public class FakeCs { public string Cpf { get; set; } }`,
	}
	for rel, content := range files {
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	rep, err := Scan(dir, Options{MinRisk: RiskLow})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	hasField := func(source, entity, field string) bool {
		for _, f := range rep.Fields {
			if f.Source == source && f.Entity == entity && f.Field == field {
				return true
			}
		}
		return false
	}

	// Java regressions
	if !hasField("java-jpa", "auditoria_pagamentos", "cpf_pagador") || !hasField("java-jpa", "auditoria_pagamentos", "salario") {
		t.Errorf("Java Allman/multiline/init regression failed; fields=%+v", rep.Fields)
	}
	if hasField("java-jpa", "auditoria_pagamentos", "senha") {
		t.Errorf("FP: Java @Transient before multiline @JsonProperty leaked senha")
	}
	if !hasField("java-jpa", "AnnotatedRecord", "cpf") || !hasField("java-jpa", "AnnotatedRecord", "email") || !hasField("java-jpa", "AnnotatedRecord", "telefone") {
		t.Errorf("Java annotated record params truncated")
	}
	if hasField("java-jpa", "InnerReq", "cpf") {
		t.Errorf("FP: nested record inside @RestController should be skipped")
	}

	// Kotlin regressions
	if !hasField("kotlin-jpa", "KtReg", "cpf_titular") || !hasField("kotlin-jpa", "KtReg", "email") ||
		!hasField("kotlin-jpa", "KtReg", "telefone") || !hasField("kotlin-jpa", "KtReg", "cep") ||
		!hasField("kotlin-jpa", "AllmanKt", "diagnostico") {
		t.Errorf("Kotlin regression failed; fields=%+v", rep.Fields)
	}
	if hasField("kotlin-jpa", "KtReg", "senha") || hasField("kotlin-jpa", "InnerPayload", "cpf") {
		t.Errorf("FP: Kotlin @field:Transient or nested data class in @RestController leaked")
	}

	// C# regressions
	if !hasField("csharp-efcore", "RealCliente", "Cpf") ||
		!hasField("csharp-efcore", "Client", "Email") ||
		!hasField("csharp-efcore", "PrimaryCliente", "email") ||
		!hasField("csharp-efcore", "AnnotatedCsDto", "Cpf") || !hasField("csharp-efcore", "AnnotatedCsDto", "Email") {
		t.Errorf("C# regression failed; fields=%+v", rep.Fields)
	}
	for _, f := range rep.Fields {
		if f.Entity == "AuthExt" || f.Entity == "SmtpSettings" || f.Entity == "MyApi" || f.Entity == "Req" || f.Entity == "FakeCs" || f.Entity == "PaymentApiClient" {
			t.Errorf("FP: C# skipped class %s emitted %+v", f.Entity, f)
		}
	}

	// PHP regressions
	if !hasField("php-doctrine", "legado_clientes", "cpf_legado") || !hasField("php-doctrine", "legado_clientes", "telefone_contato") {
		t.Errorf("PHP Doctrine untyped/inline regression failed; fields=%+v", rep.Fields)
	}
	if !hasField("php-laravel", "usuarios_real", "cpf") || !hasField("php-laravel", "usuarios_real", "email") {
		t.Errorf("PHP Eloquent backfill/array() regression failed; fields=%+v", rep.Fields)
	}
	if !hasField("php-laravel", "allman_mig", "diagnostico") {
		t.Errorf("PHP Allman Schema::create regression failed")
	}
	for _, f := range rep.Fields {
		if f.Entity == "NotAnEntityController" || f.Entity == "Fake" || (f.Entity == "allman_mig" && f.Field == "cpf") {
			t.Errorf("FP: PHP %+v should not be emitted", f)
		}
	}

	// COBOL regressions
	if !hasField("cobol-copybook", "COBOLREG", "WS-SENHA") || !hasField("cobol-copybook", "COBOLREG", "WS-CPF-ELEM") ||
		!hasField("cobol-copybook", "ANTI-FP-REC", "WS-DATA-NASCIMENTO") || !hasField("cobol-copybook", "FREE", "LK-CPF") {
		t.Errorf("COBOL free-format/01-PIC/multiline/77 regression failed; fields=%+v", rep.Fields)
	}
	for _, f := range rep.Fields {
		if f.Source == "cobol-copybook" && (f.Field == "IS-EMAIL" || f.Field == "email" || f.Field == "HAS-CPF" || f.Field == "cpf" || f.Field == "SSH-FINGERPRINT" || f.Field == "fingerprint" || f.Field == "TLS-FINGERPRINT" || f.Field == "AWS-RG" || f.Field == "rg" || f.Field == "IGNORED-CPF") {
			t.Errorf("FP: COBOL anti-FP guard failed for %+v", f)
		}
	}

	// Tracker comment regressions: ONLY 1 active tracker (GA4 in view.blade.php)
	if len(rep.Trackers) != 1 || rep.Trackers[0].File != "view.blade.php" || rep.Trackers[0].Provider != "Google Analytics (GA4 / gtag)" {
		t.Errorf("expected exactly 1 active tracker (GA4 in view.blade.php), got %+v", rep.Trackers)
	}
}
