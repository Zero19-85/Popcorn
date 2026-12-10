//! Safe hardware-facing services for Popcorn. No `unsafe` permitted: all raw
//! access goes through `popcorn-frame`.

#![no_std]
#![forbid(unsafe_code)]

pub mod fbcon;
#[rustfmt::skip]
pub mod font;
