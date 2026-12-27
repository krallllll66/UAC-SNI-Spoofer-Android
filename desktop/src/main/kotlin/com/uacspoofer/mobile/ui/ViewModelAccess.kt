package com.uacspoofer.mobile.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider

internal operator fun <T : ViewModel> ViewModelProvider.get(type: Class<T>): T = get(type.kotlin)

internal operator fun <T : ViewModel> ViewModelProvider.get(key: String, type: Class<T>): T = get(key, type.kotlin)
