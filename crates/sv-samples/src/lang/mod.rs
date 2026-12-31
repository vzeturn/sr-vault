//! One module for each language. Each has a reader for REST and one for the AWS SDK, the short memory for a secret
//! under rotation, and what is done with the values.
use crate::{Lang, Plan, Written};

mod bash;
mod csharp;
mod framework;
mod go;
mod java;
mod node;
mod php;
mod powershell;
mod python;
mod rust;

pub fn write(lang: Lang, plan: &Plan) -> Written {
    match lang {
        Lang::CSharp => csharp::write(plan),
        Lang::CSharpFramework => framework::write(plan),
        Lang::Java => java::write(plan),
        Lang::Python => python::write(plan),
        Lang::Node => node::write(plan),
        Lang::Go => go::write(plan),
        Lang::Php => php::write(plan),
        Lang::Rust => rust::write(plan),
        Lang::PowerShell => powershell::write(plan),
        Lang::Bash => bash::write(plan),
    }
}
